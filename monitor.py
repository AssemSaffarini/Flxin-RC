"""Background monitor: reads the shared database every few seconds, works out which
loggers are online, records events, and serves writes requested by the GUI and OPC UA."""
import math
import threading
import time
from datetime import datetime

import config_store
from message_log import MessageLog, values_text
from remote_db import TablesNotReady

BOOL_TYPES = ('bool', 'boolean')


def fmt(dt):
    return dt.strftime('%Y-%m-%d %H:%M:%S') if isinstance(dt, datetime) else (dt or None)


def is_bool_point(p):
    return p.get('register_type') == 'coil' or (p.get('data_type') or '').lower() in BOOL_TYPES


class WriteRejected(Exception):
    """kind: unknown | not_writable | offline | invalid | disabled | database | busy"""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


class Monitor:
    def __init__(self, remote, log_event):
        self.remote = remote
        self.log_event = log_event            # log_event(level, category, message, gateway_id=None, username=None)
        self.listeners = []                   # callables(state) run after every refresh (OPC server)
        self.state = {'db': {'connected': False, 'tables_ready': False, 'error': 'Not checked yet', 'last_ok': None, 'cycle_ms': None,
                             'url': ''},
                      'loggers': {}, 'points': {}, 'refreshed_at': None}
        self._observed = {}                   # gateway_id -> (last_seen value, RC time it changed)
        self._own_writes = {}                 # (gateway_id, point_id) -> (value, source, username)
        self._first_tick = True
        self.link = None                      # MqttLink, set by app.py
        self.messages = MessageLog()          # replaced by the one of the MQTT link, so both sources share it
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._tick_lock = threading.Lock()

    # ---------------- thread ----------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name='rc-monitor', daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def refresh_now(self):
        self._wake.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as e:  # never let the thread die
                self.log_event('error', 'system', f'Monitor error: {e}')
            cfg = config_store.load()
            interval = max(1, int(cfg.get('monitor_interval_seconds') or 5))
            if self._wake.wait(interval) and cfg.get('data_source') == 'mqtt':
                self._stop.wait(0.2)          # MQTT values arrive in bursts: handle them together
            self._wake.clear()

    # ---------------- refresh ----------------
    def tick(self):
        with self._tick_lock:
            self._tick()

    def switch(self, change):
        """Run change() (which selects the other source) with the monitor paused, then start from an
        empty state so values of the old source are never shown as current."""
        with self._tick_lock:
            try:
                change()
            finally:
                self.state = {'db': {'connected': False, 'tables_ready': False, 'error': 'Starting', 'last_ok': None,
                                     'cycle_ms': None, 'url': '', 'source': config_store.load()['data_source']},
                              'loggers': {}, 'points': {}, 'refreshed_at': None}
                self._observed, self._own_writes, self._first_tick = {}, {}, True
                self._tick()

    def _tick(self):
        if config_store.load().get('data_source') == 'mqtt':
            self._tick_mqtt()
        else:
            self._tick_db()
            self.state['db']['source'] = 'database'

    def _tick_mqtt(self):
        cfg = config_store.load()
        started, prev, st = time.time(), self.state, self.link.status()
        loggers, points = self.link.build(int(cfg.get('offline_after_seconds') or 0))
        self._log_changes(prev, loggers, points, writes=False)       # the link logs its writes itself
        self.state = {'db': {'connected': st['connected'], 'tables_ready': True, 'error': st['error'],
                             'last_ok': st['last_ok'], 'cycle_ms': int((time.time() - started) * 1000),
                             'url': 'MQTT broker', 'source': 'mqtt'},
                      'loggers': loggers, 'points': points, 'refreshed_at': fmt(datetime.now())}
        self._first_tick = False
        self._notify()

    def _tick_db(self):
        cfg = config_store.load()
        started = time.time()
        prev = self.state
        url_masked = config_store.masked_url(cfg['db'])
        try:
            self.remote.configure(config_store.database_url(cfg['db']))
            gws, hbs, pts = self.remote.snapshot()
        except TablesNotReady as e:
            msg = str(e)
            if prev['db'].get('tables_ready', True) or self._first_tick:
                self.log_event('warning', 'database', f'Connected to {url_masked}, but the tables are not built yet')
            self.state = {'db': {'connected': True, 'tables_ready': False, 'error': msg,
                                 'last_ok': fmt(datetime.now()), 'cycle_ms': None, 'url': url_masked},
                          'loggers': {}, 'points': {}, 'refreshed_at': fmt(datetime.now())}
            self._first_tick = False
            self._notify()
            return
        except Exception as e:
            msg = str(e).strip().splitlines()[0][:300] if str(e).strip() else type(e).__name__
            if prev['db']['connected'] or self._first_tick:
                self.log_event('error', 'database', f'Database connection failed ({url_masked}): {msg}')
            # keep the last known state; the GUI/OPC show it as unknown while db_unreachable is set
            loggers = {gid: dict(lg, db_unreachable=True) for gid, lg in prev['loggers'].items()}
            self.state = {'db': {'connected': False, 'tables_ready': prev['db'].get('tables_ready', False), 'error': msg, 'last_ok': prev['db'].get('last_ok'),
                                 'cycle_ms': None, 'url': url_masked},
                          'loggers': loggers, 'points': prev['points'], 'refreshed_at': fmt(datetime.now())}
            self._first_tick = False
            self._notify()
            return

        now = datetime.now()
        if not prev['db']['connected']:
            self.log_event('info', 'database', f'Connected to database {url_masked}')

        registered = {g['gateway_id']: g for g in gws}
        heartbeats = {h['gateway_id']: h for h in hbs}
        by_gateway = {}
        for p in pts:
            by_gateway.setdefault(p['gateway_id'], []).append(p)

        offline_after_cfg = int(cfg.get('offline_after_seconds') or 0)
        loggers, points = {}, {}
        for gid in sorted(set(registered) | set(heartbeats) | set(by_gateway)):
            reg, hb, rows = registered.get(gid), heartbeats.get(gid), by_gateway.get(gid, [])
            last_seen = hb.get('last_seen') if hb else None
            interval = (hb.get('interval_seconds') if hb else None) or 10
            threshold = offline_after_cfg or (3 * interval + 10)

            seen_before = self._observed.get(gid)
            if last_seen is not None and (seen_before is None or seen_before[0] != last_seen):
                # first observation: we cannot know when it was written, rely on the clock compare below
                self._observed[gid] = (last_seen, now if seen_before is not None else None)
            observed_at = self._observed.get(gid, (None, None))[1]
            if observed_at is not None:
                online = (now - observed_at).total_seconds() <= threshold
            else:
                online = last_seen is not None and abs((now - last_seen).total_seconds()) <= threshold

            value_ts = [r['value_ts'] for r in rows if r.get('value_ts')]
            write_ts = [r['write_ts'] for r in rows if r.get('write_ts')]
            name = (reg or {}).get('name') or (hb or {}).get('gateway_name') or (rows[0]['gateway_name'] if rows else None) or gid
            loggers[gid] = {
                'gateway_id': gid, 'name': name, 'description': (reg or {}).get('description') or '',
                'registered': reg is not None, 'created_at': fmt((reg or {}).get('created_at')),
                'online': bool(online and reg is not None), 'last_seen': fmt(last_seen),
                # our clock when we saw it arrive; before that only the logger's own time is known
                'received_at': fmt(observed_at or last_seen),
                'last_seen_ago': int((now - observed_at).total_seconds()) if observed_at else None,
                'interval': interval, 'offline_after': threshold, 'status': (hb or {}).get('status'),
                'points': len(rows), 'writable_points': sum(1 for r in rows if r.get('writable')),
                'devices': len({r.get('device_id') for r in rows}),
                'pending_writes': sum(1 for r in rows if r.get('rc_write')),
                'last_data': fmt(max(value_ts)) if value_ts else None,
                'last_write': fmt(max(write_ts)) if write_ts else None,
                'db_unreachable': False,
            }
            for r in rows:
                key = f"{gid}:{r['point_id']}"
                old = prev['points'].get(key)
                p = {
                    'key': key, 'gateway_id': gid, 'logger_name': name, 'point_id': r['point_id'],
                    'point_name': r.get('point_name'), 'device_id': r.get('device_id'),
                    'device_name': r.get('device_name'), 'device_type': r.get('device_type'),
                    'register_type': r.get('register_type'), 'address': r.get('address'),
                    'data_type': r.get('data_type'), 'writable': bool(r.get('writable')),
                    'rc_write': int(r.get('rc_write') or 0), 'write_status': r.get('write_status'),
                    'write_ts': fmt(r.get('write_ts')), 'updated_at': fmt(r.get('updated_at')),
                }
                if p['rc_write']:
                    # value column holds the requested value until the logger applies it
                    p['value'] = old['value'] if old else None
                    p['value_ts'] = old['value_ts'] if old else None
                    p['pending_value'] = r.get('value')
                else:
                    p['value'] = r.get('value')
                    p['value_ts'] = fmt(r.get('value_ts'))
                    p['pending_value'] = None
                p['is_bool'] = is_bool_point(p)
                points[key] = p

        self._log_changes(prev, loggers, points)
        self.state = {'db': {'connected': True, 'tables_ready': True, 'error': None, 'last_ok': fmt(now),
                             'cycle_ms': int((time.time() - started) * 1000), 'url': url_masked},
                      'loggers': loggers, 'points': points, 'refreshed_at': fmt(now)}
        self._first_tick = False
        self._notify()

    def _notify(self):
        for fn in list(self.listeners):
            try:
                fn(self.state)
            except Exception as e:
                self.log_event('error', 'system', f'State listener error: {e}')

    def _log_changes(self, prev, loggers, points, writes=True):
        first = self._first_tick or (not prev['db']['connected'] and not prev['loggers'])
        for gid, lg in loggers.items():
            old = prev['loggers'].get(gid)
            if old is None:
                if first:
                    self.log_event('info', 'logger', f"Logger '{lg['name']}' is {'online' if lg['online'] else 'offline'} "
                                                     f"({lg['points']} points)", gateway_id=gid)
                elif lg['registered']:
                    self.log_event('info', 'logger', f"Logger '{lg['name']}' added", gateway_id=gid)
                continue
            if old.get('online') != lg['online']:
                if lg['online']:
                    self.log_event('info', 'logger', f"Logger '{lg['name']}' is online", gateway_id=gid)
                else:
                    self.log_event('warning', 'logger', f"Logger '{lg['name']}' went offline "
                                                        f"(last heartbeat {lg['last_seen'] or 'never'})", gateway_id=gid)
            if old.get('points') != lg['points'] and old.get('points') is not None:
                self.log_event('info', 'logger', f"Logger '{lg['name']}' now publishes {lg['points']} points "
                                                 f"(was {old['points']})", gateway_id=gid)
            if old.get('registered') and not lg['registered']:
                self.log_event('warning', 'logger', f"Logger '{lg['name']}' is no longer registered", gateway_id=gid)
        for gid, old in prev['loggers'].items():
            if gid not in loggers:
                self.log_event('info', 'logger', f"Logger '{old['name']}' removed", gateway_id=gid)

        if writes:
            self._note_messages(prev, loggers, points)
        for key, p in points.items() if writes else ():
            old = prev['points'].get(key)
            if old is None:
                continue
            label = f"{p['logger_name']} / {p['device_name']} / {p['point_name']}"
            if old['rc_write'] and not p['rc_write']:
                req = self._own_writes.pop((p['gateway_id'], p['point_id']), None)
                who = f" (requested by {req[1]}{' ' + req[2] if req and req[2] else ''})" if req else ''
                status = p['write_status'] or ''
                level = 'info' if status.startswith('OK') else 'warning'
                self.log_event(level, 'write', f"Write to {label}: {status}{who}",
                               gateway_id=p['gateway_id'], username=req[2] if req else None)
            elif not old['rc_write'] and p['rc_write'] and (p['gateway_id'], p['point_id']) not in self._own_writes:
                self.log_event('info', 'write', f"Write of {p['pending_value']} to {label} requested by another "
                                                f"database client", gateway_id=p['gateway_id'])

    def _note_messages(self, prev, loggers, points):
        """Database mode: what changed in the tables is what the logger sent."""
        changed = {}
        for p in points.values():
            old, gid = prev['points'].get(p['key']), p['gateway_id']
            if old is None:
                continue
            if old['rc_write'] and not p['rc_write']:
                self.messages.add(gid, 'in', 'ack', f"{p['point_name']}: {p['write_status'] or 'done'}",
                                  {'point_id': p['point_id'], 'value': p['value'], 'write_status': p['write_status']})
            elif not p['rc_write'] and (old['value'], old['value_ts']) != (p['value'], p['value_ts']):
                changed.setdefault(gid, []).append(p)
        for gid, ps in changed.items():
            self.messages.add(gid, 'in', 'values', values_text([[p['point_id'], p['value']] for p in ps],
                                                               {p['point_id']: p['point_name'] for p in ps}),
                              {'values': [[p['point_id'], p['value'], p['value_ts']] for p in ps]})
        for gid, lg in loggers.items():
            old = prev['loggers'].get(gid)
            if old and lg['last_seen'] and old['last_seen'] != lg['last_seen']:
                self.messages.add(gid, 'in', 'hb', f"{lg['points']} points, {lg['status']}",
                                  {'last_seen': lg['last_seen'], 'interval_seconds': lg['interval'], 'status': lg['status']})

    # ---------------- writes ----------------
    def validate_write(self, gateway_id, point_id, value):
        """In-memory checks only (fast; safe to call from the OPC server thread).
        Returns (point, value_to_store)."""
        cfg = config_store.load()
        if not self.state['db']['connected']:
            raise WriteRejected('database', 'The MQTT broker is not connected' if cfg.get('data_source') == 'mqtt'
                                else 'The database is not connected')
        p = self.state['points'].get(f'{gateway_id}:{point_id}')
        lg = self.state['loggers'].get(gateway_id)
        if p is None or lg is None:
            raise WriteRejected('unknown', f'Point {point_id} of logger {gateway_id} not found')
        if not lg['registered']:
            raise WriteRejected('not_writable', f"Logger '{lg['name']}' is not registered")
        if not p['writable']:
            raise WriteRejected('not_writable', f"Point '{p['point_name']}' is not writable "
                                                f"(enable Writable on the logger)")
        if cfg.get('data_source') == 'mqtt' and self.link.is_pending(gateway_id, point_id):
            raise WriteRejected('busy', 'A write to this point is still waiting for the logger')
        if cfg.get('require_logger_online_for_writes', True) and not lg['online']:
            raise WriteRejected('offline', f"Logger '{lg['name']}' is offline; write not sent")
        if p['is_bool']:
            if isinstance(value, bool):
                v = 1.0 if value else 0.0
            elif isinstance(value, (int, float)) and value in (0, 1):
                v = float(value)
            elif str(value).strip().lower() in ('1', 'true', 'on', 'yes'):
                v = 1.0
            elif str(value).strip().lower() in ('0', 'false', 'off', 'no'):
                v = 0.0
            else:
                raise WriteRejected('invalid', 'Value must be true/false (or 1/0) for a coil or boolean point')
        else:
            if isinstance(value, bool):
                raise WriteRejected('invalid', 'A numeric value is required')
            try:
                v = float(value)
            except (TypeError, ValueError):
                raise WriteRejected('invalid', 'A numeric value is required')
            if not math.isfinite(v):
                raise WriteRejected('invalid', 'Value must be a finite number')
        return p, v

    def submit_write(self, gateway_id, point_id, value, source, username=None):
        """Validate and flag the point in the database. Returns a message; raises WriteRejected."""
        try:
            p, v = self.validate_write(gateway_id, point_id, value)
        except WriteRejected as e:
            self.log_event('warning', 'write', f"Write of {value!r} to point {point_id} rejected [{source}]: {e}",
                           gateway_id=gateway_id, username=username)
            raise
        label = f"{p['logger_name']} / {p['device_name']} / {p['point_name']}"
        if config_store.load().get('data_source') == 'mqtt':
            try:
                self.link.request_write(gateway_id, point_id, v, source, username, label)
            except WriteRejected as e:
                self.log_event('warning', 'write', f'Write of {v:g} to {label} rejected [{source}]: {e}',
                               gateway_id=gateway_id, username=username)
                raise
            self.log_event('info', 'write', f'Write of {v:g} to {label} sent to the logger [{source}]',
                           gateway_id=gateway_id, username=username)
            self.refresh_now()
            return f'Write of {v:g} sent; waiting for the logger to confirm it'
        status = f"PENDING {v:g} ({source}{' ' + username if username else ''})"
        try:
            ok = self.remote.request_write(gateway_id, point_id, v, status)
        except Exception as e:
            msg = str(e).strip().splitlines()[0][:200]
            self.log_event('error', 'write', f"Write of {v:g} to {label} failed: database error: {msg}",
                           gateway_id=gateway_id, username=username)
            raise WriteRejected('database', f'Database error: {msg}')
        if not ok:
            self.log_event('warning', 'write', f"Write of {v:g} to {label} rejected: point is not writable "
                                               f"in the database", gateway_id=gateway_id, username=username)
            raise WriteRejected('not_writable', 'Point is not writable in the database')
        self._own_writes[(gateway_id, point_id)] = (v, source, username)
        self.messages.add(gateway_id, 'out', 'write', f"Set {p['point_name']} to {v:g} ({source}{' ' + username if username else ''})",
                          {'point_id': point_id, 'value': v, 'rc_write': 1})
        self.log_event('info', 'write', f"Write of {v:g} to {label} sent to the logger [{source}]",
                       gateway_id=gateway_id, username=username)
        self.refresh_now()
        return f"Write of {v:g} queued; the logger applies it at its next heartbeat"
