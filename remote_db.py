"""Access to the shared PostgreSQL database that the Flxin DL101 loggers sync with.

Tables (same definitions as the logger's Cloud Sync, so either side can create them):
  gateways            - loggers allowed to sync (managed by Flxin RC)
  live_points         - one row per point per logger; rc_write = 1 means "RC asked for a write"
  gateway_heartbeats  - one row per logger, updated every heartbeat
"""
import threading

from sqlalchemy import (Column, DateTime, Float, Integer, MetaData, String, Table, UniqueConstraint,
                        create_engine, inspect, text)

md = MetaData()

gateways = Table(
    'gateways', md,
    Column('id', Integer, primary_key=True, autoincrement=True),
    Column('gateway_id', String(64), nullable=False, unique=True),
    Column('name', String(255)),
    Column('description', String(255)),
    Column('created_at', DateTime),
)

live_points = Table(
    'live_points', md,
    Column('id', Integer, primary_key=True, autoincrement=True),
    Column('gateway_id', String(64), nullable=False),
    Column('gateway_name', String(255)),
    Column('device_id', Integer),
    Column('device_name', String(255)),
    Column('device_type', String(32)),
    Column('point_id', Integer, nullable=False),
    Column('point_name', String(255)),
    Column('register_type', String(32)),
    Column('address', Integer),
    Column('data_type', String(32)),
    Column('writable', Integer, nullable=False, server_default=text('0')),
    Column('value', Float(precision=53)),
    Column('value_ts', DateTime),
    Column('rc_write', Integer, nullable=False, server_default=text('0')),
    Column('write_status', String(255)),
    Column('write_ts', DateTime),
    Column('updated_at', DateTime),
    UniqueConstraint('gateway_id', 'point_id', name='uq_live_points_gateway_point'),
)

gateway_heartbeats = Table(
    'gateway_heartbeats', md,
    Column('id', Integer, primary_key=True, autoincrement=True),
    Column('gateway_id', String(64), nullable=False, unique=True),
    Column('gateway_name', String(255)),
    Column('last_seen', DateTime),
    Column('interval_seconds', Integer),
    Column('points', Integer),
    Column('status', String(255)),
)

_GATEWAY_EXTRA_COLUMNS = {'name': 'VARCHAR(255)', 'description': 'VARCHAR(255)', 'created_at': 'TIMESTAMP'}


class RemoteDB:
    def __init__(self):
        self._lock = threading.RLock()
        self.engine = None
        self.url = None
        self._tables_ready = False
        self._gateway_cols = None

    # ---------------- connection ----------------
    def configure(self, url):
        with self._lock:
            if url == self.url and self.engine is not None:
                return
            if self.engine is not None:
                try:
                    self.engine.dispose()
                except Exception:
                    pass
            kwargs = {'pool_pre_ping': True, 'pool_recycle': 280}
            if url.startswith('postgresql'):
                kwargs['connect_args'] = {'connect_timeout': 10}
            self.engine = create_engine(url, **kwargs)
            self.url = url
            self._tables_ready = False
            self._gateway_cols = None

    @staticmethod
    def test(url):
        kwargs = {}
        if url.startswith('postgresql'):
            kwargs['connect_args'] = {'connect_timeout': 10}
        eng = create_engine(url, **kwargs)
        try:
            with eng.connect() as conn:
                conn.execute(text('SELECT 1'))
                version = ''
                if url.startswith('postgresql'):
                    version = conn.execute(text('SELECT version()')).scalar() or ''
            return version.split(',')[0] if version else 'connected'
        finally:
            eng.dispose()

    def ensure_tables(self):
        """Create missing tables; add RC columns to a gateways table created by hand."""
        with self._lock:
            if self._tables_ready:
                return
            md.create_all(self.engine)
            cols = {c['name'] for c in inspect(self.engine).get_columns('gateways')}
            with self.engine.begin() as conn:
                for col, ddl in _GATEWAY_EXTRA_COLUMNS.items():
                    if col not in cols:
                        conn.execute(text(f'ALTER TABLE gateways ADD COLUMN {col} {ddl}'))
                        cols.add(col)
            self._gateway_cols = cols
            self._tables_ready = True

    # ---------------- reads ----------------
    def snapshot(self):
        """Everything the monitor needs in one connection."""
        self.ensure_tables()
        with self.engine.connect() as conn:
            gw_rows = conn.execute(gateways.select().with_only_columns(
                gateways.c.gateway_id, gateways.c.name, gateways.c.description, gateways.c.created_at
            ).order_by(gateways.c.gateway_id)).mappings().all()
            hb_rows = conn.execute(gateway_heartbeats.select()).mappings().all()
            pt_rows = conn.execute(live_points.select().order_by(
                live_points.c.gateway_id, live_points.c.device_id, live_points.c.point_id)).mappings().all()
        return [dict(r) for r in gw_rows], [dict(r) for r in hb_rows], [dict(r) for r in pt_rows]

    # ---------------- logger registry ----------------
    def add_gateway(self, gateway_id, name, description, created_at):
        self.ensure_tables()
        with self.engine.begin() as conn:
            exists = conn.execute(gateways.select().with_only_columns(gateways.c.gateway_id)
                                  .where(gateways.c.gateway_id == gateway_id)).first()
            if exists:
                raise ValueError(f'Logger {gateway_id} is already registered')
            conn.execute(gateways.insert().values(gateway_id=gateway_id, name=name,
                                                  description=description, created_at=created_at))

    def update_gateway(self, gateway_id, name, description):
        self.ensure_tables()
        with self.engine.begin() as conn:
            conn.execute(gateways.update().where(gateways.c.gateway_id == gateway_id)
                         .values(name=name, description=description))

    def delete_gateway(self, gateway_id, purge_data=False):
        self.ensure_tables()
        with self.engine.begin() as conn:
            conn.execute(gateways.delete().where(gateways.c.gateway_id == gateway_id))
            if purge_data:
                conn.execute(live_points.delete().where(live_points.c.gateway_id == gateway_id))
                conn.execute(gateway_heartbeats.delete().where(gateway_heartbeats.c.gateway_id == gateway_id))

    # ---------------- writes ----------------
    def request_write(self, gateway_id, point_id, value, status):
        """Flag a point for writing: value and rc_write in ONE statement, so the logger
        can never publish in between. Returns True when a writable row was updated."""
        self.ensure_tables()
        with self.engine.begin() as conn:
            res = conn.execute(
                live_points.update()
                .where(live_points.c.gateway_id == gateway_id, live_points.c.point_id == point_id,
                       live_points.c.writable == 1)
                .values(value=value, rc_write=1, write_status=status[:255])
            )
            return res.rowcount > 0
