"""Access to the shared PostgreSQL database that the Flxin DL101 loggers sync with.

Tables (same definitions as the logger's Cloud Sync, so either side can create them;
Flxin RC builds them on request from the Database page):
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

REQUIRED_TABLES = (gateways, live_points, gateway_heartbeats)


class TablesNotReady(Exception):
    """The database is reachable but the Flxin tables are missing or incomplete."""


class RemoteDB:
    def __init__(self):
        self._lock = threading.RLock()
        self.engine = None
        self.url = None
        self._tables_ready = False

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

    # ---------------- tables ----------------
    def inspect_tables(self):
        """Per required table: {'name', 'exists', 'missing_columns', 'rows'}."""
        insp = inspect(self.engine)
        existing = set(insp.get_table_names())
        out = []
        with self.engine.connect() as conn:
            for t in REQUIRED_TABLES:
                info = {'name': t.name, 'exists': t.name in existing, 'missing_columns': [], 'rows': None}
                if info['exists']:
                    cols = {c['name'] for c in insp.get_columns(t.name)}
                    info['missing_columns'] = [c.name for c in t.columns if c.name not in cols]
                    info['rows'] = conn.execute(text(f'SELECT COUNT(*) FROM {t.name}')).scalar()
                out.append(info)
        return out

    def ensure_tables(self):
        """Check (not create) that the tables exist. They are built from the Database page."""
        with self._lock:
            if self._tables_ready:
                return
            problems = []
            for info in self.inspect_tables():
                if not info['exists']:
                    problems.append(f"{info['name']} missing")
                elif info['missing_columns']:
                    problems.append(f"{info['name']} needs columns {', '.join(info['missing_columns'])}")
            if problems:
                raise TablesNotReady('Database tables are not built (' + '; '.join(problems) +
                                     '). Open Settings > Database and click Build tables.')
            self._tables_ready = True

    def build_tables(self, step):
        """Create missing tables and columns, reporting progress.
        step(label, status, detail='') is called with status 'running', 'done', 'skipped' or 'error'.
        Existing tables and data are never dropped or changed."""
        with self._lock:
            step('Connect to the database', 'running')
            with self.engine.connect() as conn:
                version = ''
                if self.engine.dialect.name == 'postgresql':
                    version = (conn.execute(text('SELECT version()')).scalar() or '').split(',')[0]
            step('Connect to the database', 'done', version or self.engine.dialect.name)

            for t in REQUIRED_TABLES:
                label = f'Table {t.name}'
                step(label, 'running')
                insp = inspect(self.engine)
                if t.name not in insp.get_table_names():
                    t.create(self.engine)
                    step(label, 'done', f'Created ({len(t.columns)} columns)')
                    continue
                cols = {c['name'] for c in insp.get_columns(t.name)}
                missing = [c for c in t.columns if c.name not in cols]
                if not missing:
                    step(label, 'skipped', 'Already exists, nothing to change')
                    continue
                with self.engine.begin() as conn:
                    for c in missing:
                        ddl = c.type.compile(dialect=self.engine.dialect)
                        default = ''
                        if c.server_default is not None:
                            default = f' DEFAULT {c.server_default.arg.text}'
                        nullable = '' if c.nullable or not default else ' NOT NULL'
                        conn.execute(text(f'ALTER TABLE {t.name} ADD COLUMN {c.name} {ddl}{default}{nullable}'))
                step(label, 'done', 'Already exists; added column(s) ' + ', '.join(c.name for c in missing))

            step('Verify tables', 'running')
            self._tables_ready = False
            infos = self.inspect_tables()
            bad = [i['name'] for i in infos if not i['exists'] or i['missing_columns']]
            if bad:
                step('Verify tables', 'error', 'Still incomplete: ' + ', '.join(bad))
                raise TablesNotReady('Tables still incomplete: ' + ', '.join(bad))
            self._tables_ready = True
            step('Verify tables', 'done', ', '.join(f"{i['name']} ({i['rows']} rows)" for i in infos))
            return infos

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
