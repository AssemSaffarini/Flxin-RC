"""MQTT link to the loggers: the alternative to the shared PostgreSQL database.

  MosquittoBroker  runs mosquitto as a child process (config, passwords and ACL written here)
  MqttLink         Flxin RC's own MQTT client; keeps the latest state of every logger and turns it
                   into the same loggers / points dictionaries the database source produces

Message format: docs/mqtt_protocol.md. Loggers reach the WebSocket listener on 127.0.0.1 through
the Cloudflare Tunnel; a second listener for the local network is optional.
"""
import base64
import collections
import hashlib
import json
import math
import os
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import datetime

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

import config_store
from message_log import MessageLog, values_text
from monitor import WriteRejected, fmt, is_bool_point

ROOT = 'flxin/v1'
INTERNAL_USER = 'rc.internal'          # gateway ids cannot contain a dot
WRITE_TTL_MS = 10000
ACK_TIMEOUT = 15.0
TIME_EVERY = 5.0
CACHE_EVERY = 60.0
MAX_POINTS = 20000
CACHE_PATH = os.path.join(config_store.INSTANCE_DIR, 'mqtt_cache.json')


class BrokerError(Exception):
    pass


def hash_password(password, iterations=101):
    """Password hash in the format of mosquitto_passwd (PBKDF2-SHA512). Logger passwords are
    random and long, so mosquitto's default iteration count is enough."""
    salt = secrets.token_bytes(12)
    digest = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, iterations)
    return f'$7${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}'


def new_password():
    return secrets.token_urlsafe(18)


def mosquitto_path():
    p = os.environ.get('RC_MOSQUITTO') or shutil.which('mosquitto')
    if not p and os.path.exists('/usr/sbin/mosquitto'):      # not on PATH for normal users
        p = '/usr/sbin/mosquitto'
    return p


# --------------------------------------------------------------------------- broker process
class MosquittoBroker:
    """state: 'stopped' | 'starting' | 'running' | 'failed'. Same generation scheme as TunnelProcess."""

    def __init__(self, on_event):
        self.on_event = on_event
        self._lock = threading.RLock()
        self._proc = None
        self._gen = 0
        self._dir = None
        self._users = {}
        self._cfg = {}
        self.internal_password = ''
        self.lines = collections.deque(maxlen=300)
        self.state = 'stopped'
        self.last_error = None

    def _drop_to(self):
        """(user) to run as when Flxin RC itself is root: never run the broker as root."""
        if getattr(os, 'geteuid', lambda: 1)() != 0:
            return None
        import pwd
        for name in ('mosquitto', 'nobody'):
            try:
                return pwd.getpwnam(name)
            except KeyError:
                pass
        raise BrokerError("The 'mosquitto' system user is missing")

    def _write(self, name, text):
        path = os.path.join(self._dir, name)
        tmp = path + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        pw = self._drop_to()
        if pw:
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
        os.replace(tmp, path)
        return path

    def _write_users(self):
        users = {INTERNAL_USER: hash_password(self.internal_password)}
        users.update({g: h for g, h in self._users.items() if h})
        self._write('passwd', ''.join(f'{u}:{h}\n' for u, h in sorted(users.items())))

    def _write_config(self):
        if self._dir is None:
            # root: a private directory the mosquitto user can read (the data directory is root-only)
            self._dir = tempfile.mkdtemp(prefix='flxin-rc-mqtt-')
            pw = self._drop_to()
            if pw:
                os.chown(self._dir, pw.pw_uid, pw.pw_gid)
        self._write_users()
        self._write('acl', (f'user {INTERNAL_USER}\ntopic readwrite {ROOT}/#\n\n'
                            f'pattern write {ROOT}/%u/up/#\npattern read {ROOT}/%u/down/#\n'
                            f'pattern read {ROOT}/rc/time\n'))
        d = self._dir
        lan = ([f"listener {int(self._cfg.get('lan_port') or 9002)} 0.0.0.0", 'protocol websockets',
                'use_username_as_clientid true'] if self._cfg.get('lan_enabled') else [])
        return self._write('mosquitto.conf', '\n'.join([
            'per_listener_settings false', 'allow_anonymous false',
            f'password_file {d}/passwd', f'acl_file {d}/acl',
            'persistence false', 'max_queued_messages 1000', 'max_packet_size 4194304',
            'log_dest stdout', 'log_type error', 'log_type warning', 'log_type notice', 'connection_messages true',
            f"listener {int(self._cfg.get('port') or 1883)} 127.0.0.1", 'use_username_as_clientid true',
            f"listener {int(self._cfg.get('ws_port') or 9001)} {self._cfg.get('ws_host') or '127.0.0.1'}",
            'protocol websockets', 'use_username_as_clientid true', *lan, '']))

    def start(self, cfg, users):
        if not mosquitto_path():
            raise BrokerError('The MQTT broker (mosquitto) is not installed. Docker: rebuild the image '
                              '(docker compose build rc). Linux PC: run install.sh again.')
        with self._lock:
            self._gen += 1
            self._kill()
            self._cfg, self._users = dict(cfg), dict(users)
            self.internal_password = secrets.token_urlsafe(24)
            conf = self._write_config()
            self.state, self.last_error = 'starting', None
            threading.Thread(target=self._run, args=(self._gen, conf), daemon=True, name='mosquitto').start()

    def stop(self):
        with self._lock:
            self._gen += 1
            self._kill()
            self._proc, self.state = None, 'stopped'
            if self._dir:
                shutil.rmtree(self._dir, ignore_errors=True)
                self._dir = None

    def set_users(self, users):
        """Apply new, changed or revoked logins without dropping the other loggers."""
        with self._lock:
            self._users = dict(users)
            if self.state == 'stopped':
                return
            self._write_users()
            if self._proc and self._proc.poll() is None and hasattr(signal, 'SIGHUP'):
                self._proc.send_signal(signal.SIGHUP)

    def log(self, n=150):
        return '\n'.join(list(self.lines)[-n:])

    def _kill(self):
        p = self._proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    def _run(self, gen, conf):
        backoff = 2
        while True:
            with self._lock:
                if gen != self._gen:
                    return
                kw = {}
                try:
                    pw = self._drop_to()
                    if pw:
                        kw = {'user': pw.pw_uid, 'group': pw.pw_gid, 'extra_groups': []}
                    proc = subprocess.Popen([mosquitto_path(), '-c', conf], stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, text=True, errors='replace', bufsize=1, **kw)
                    self._proc = proc
                except Exception as e:
                    proc, self.last_error, self.state = None, str(e), 'failed'
            started = time.time()
            if proc:
                for line in proc.stdout:
                    line = line.rstrip()
                    self.lines.append(line)
                    if gen == self._gen and 'Error:' in line:
                        self.last_error = line.split('Error:', 1)[1].strip().rstrip('.')[:300]
                proc.wait()
            with self._lock:
                if gen != self._gen:
                    return
                self.state = 'failed'
                self.last_error = self.last_error or f'exit code {proc.returncode if proc else "-"}'
            if time.time() - started > 60:
                backoff = 2
            self.on_event('error', f'MQTT broker stopped ({self.last_error}); starting it again in {backoff} s')
            time.sleep(backoff)
            backoff = min(backoff * 2, 60)


# --------------------------------------------------------------------------- message checks
def _num(v):
    """A finite float or None. Raises ValueError for anything else."""
    if v is None:
        return None
    if isinstance(v, (bool, int, float)):
        v = float(v)
        if math.isfinite(v):
            return v
    raise ValueError('value is not a finite number')


def _when(ms):
    """UTC epoch ms -> local datetime (or None)."""
    if isinstance(ms, bool) or not isinstance(ms, (int, float)) or not 0 < ms < 4102444800000:
        return None
    return datetime.fromtimestamp(ms / 1000.0)


def _text(v, n=255):
    return None if v is None else str(v)[:n]


def _int(v, lo=-2**31, hi=2**31 - 1):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError('not a valid whole number')
    return v


def clean_meta(d):
    pts = {}
    raw = d.get('points')
    if not isinstance(raw, list) or len(raw) > MAX_POINTS:
        raise ValueError('points must be a list')
    for p in raw:
        pid = _int(p['point_id'], 0)
        pts[pid] = {
            'point_name': _text(p.get('point_name')) or f'Point {pid}',
            'device_id': _int(p.get('device_id') or 0), 'device_name': _text(p.get('device_name')),
            'device_type': _text(p.get('device_type'), 32), 'register_type': _text(p.get('register_type'), 32),
            'address': _int(p['address']) if p.get('address') is not None else None,
            'data_type': _text(p.get('data_type'), 32), 'writable': bool(p.get('writable')),
        }
    hb = d.get('heartbeat_s')
    return {'gateway_name': _text(d.get('gateway_name')), 'app_version': _text(d.get('app_version'), 40),
            'heartbeat_s': min(300, max(1, int(hb))) if isinstance(hb, (int, float)) else 10, 'points': pts}


class _Logger:
    def __init__(self):
        self.online = False            # last known status
        self.last_rx = None            # monotonic time of the last live message
        self.last_seen = None          # local datetime of the last live message
        self.meta = None
        self.values = {}               # point_id -> (value, local datetime)
        self.results = {}              # point_id -> (write_status, datetime)
        self.status_text = None
        self.sid = None
        self.seq = 0
        self.snapshot_asked = 0.0


# --------------------------------------------------------------------------- client
class MqttLink:
    def __init__(self, log_event, on_change, get_users):
        self.log_event = log_event
        self.on_change = on_change             # wake the monitor
        self.get_users = get_users             # () -> {gateway_id: {'name','description','created_at','password_hash'}}
        self.messages = MessageLog()
        self.broker = MosquittoBroker(lambda level, msg: log_event(level, 'mqtt', msg))
        self.registry = {}
        self.connected = False
        self.running = False
        self.error = None
        self.last_ok = None
        self._lock = threading.RLock()
        self._l = {}                           # gateway_id -> _Logger
        self._pending = {}                     # (gid, pid) -> dict
        self._late = collections.OrderedDict()  # write id -> dict, timed out (a late ack still counts)
        self._client = None
        self._stop = threading.Event()
        self._bad = {}                         # gid -> time of the last bad-message log line
        self._was_online = {}
        self._dirty = False

    # ---------------- lifecycle ----------------
    def start(self, cfg):
        self.stop()
        self.registry = self.get_users()
        self.broker.start(cfg, self._hashes())
        self._load_cache()
        self.error, self.running = 'Connecting to the MQTT broker', True
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=INTERNAL_USER, protocol=mqtt.MQTTv5)
        c.username_pw_set(INTERNAL_USER, self.broker.internal_password)
        c.on_connect, c.on_disconnect, c.on_message = self._on_connect, self._on_disconnect, self._on_message
        c.reconnect_delay_set(1, 10)
        self._client = c
        self._stop = threading.Event()
        c.connect_async('127.0.0.1', int(cfg.get('port') or 1883), keepalive=30, clean_start=True)
        c.loop_start()
        threading.Thread(target=self._ticker, args=(self._stop,), daemon=True, name='rc-mqtt').start()

    def stop(self):
        if not self.running:
            return
        self._stop.set()
        self.running = self.connected = False
        c, self._client = self._client, None
        if c:
            c.on_disconnect = c.on_message = None
            c.disconnect()
            c.loop_stop()
        self._save_cache(force=True)
        self.broker.stop()
        with self._lock:
            self._l, self._pending, self._was_online = {}, {}, {}

    def _hashes(self):
        return {g: r['password_hash'] for g, r in self.registry.items() if r.get('password_hash')}

    def reload_users(self):
        """After a logger was added, changed, revoked or removed."""
        self.registry = self.get_users()
        if not self.running:
            return
        self.broker.set_users(self._hashes())
        with self._lock:
            for gid in [g for g in self._l if g not in self.registry]:
                del self._l[gid]
                self._was_online.pop(gid, None)
                for k in [k for k in self._pending if k[0] == gid]:
                    del self._pending[k]
                for t in ('status', 'meta'):          # forget its retained messages
                    if self._client:
                        self._client.publish(f'{ROOT}/{gid}/up/{t}', b'', qos=1, retain=True)
            self._dirty = True
        self.on_change()

    def status(self):
        return {'running': self.running, 'connected': self.connected, 'broker': self.broker.state,
                'error': self.error or (self.broker.last_error if self.broker.state == 'failed' else None),
                'last_ok': fmt(self.last_ok), 'installed': bool(mosquitto_path()),
                'pending_writes': len(self._pending)}

    # ---------------- cache: point list and last values survive a restart, so the SCADA
    # addresses of a logger that is offline at that moment do not disappear
    def _load_cache(self):
        try:
            with open(CACHE_PATH, encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            return
        with self._lock:
            for gid, d in data.items():
                if gid not in self.registry:
                    continue
                try:
                    lg = self._l.setdefault(gid, _Logger())
                    lg.meta = clean_meta(d['meta'])
                    lg.values = {int(k): (_num(v[0]), _when(v[1])) for k, v in d['values'].items()}
                    lg.last_seen = _when(d.get('last_seen'))
                except (KeyError, ValueError, TypeError):
                    self._l.pop(gid, None)

    def _save_cache(self, force=False):
        with self._lock:
            if not (self._dirty or force):
                return
            self._dirty = False
            ms = lambda t: int(t.timestamp() * 1000) if t else None
            data = {gid: {'meta': dict(lg.meta, points=[dict(p, point_id=i) for i, p in lg.meta['points'].items()]),
                          'values': {k: [v[0], ms(v[1])] for k, v in lg.values.items()}, 'last_seen': ms(lg.last_seen)}
                    for gid, lg in self._l.items() if lg.meta}
        try:
            with open(CACHE_PATH + '.tmp', 'w', encoding='utf-8') as f:
                json.dump(data, f)
            os.replace(CACHE_PATH + '.tmp', CACHE_PATH)
        except OSError as e:
            self.log_event('warning', 'mqtt', f'Could not save the MQTT cache: {e}')

    # ---------------- MQTT callbacks (paho thread) ----------------
    def _on_connect(self, client, userdata, flags, rc, props):
        if rc.is_failure:
            self.error = f'The MQTT broker refused the connection: {rc}'
            return
        self.connected, self.error, self.last_ok = True, None, datetime.now()
        self.broker.state, self.broker.last_error = 'running', None
        client.subscribe(f'{ROOT}/+/up/#', qos=1)
        self.log_event('info', 'mqtt', 'MQTT broker is running')
        self._send_time()
        for gid in list(self.registry):
            self._ask_snapshot(gid)
        self.on_change()

    def _on_disconnect(self, client, userdata, flags, rc, props):
        if self.connected:
            self.log_event('error', 'mqtt', f'Connection to the MQTT broker lost: {rc}')
        self.connected, self.error = False, 'The MQTT broker is not reachable'
        self.on_change()

    def _on_message(self, client, userdata, msg):
        gid = '?'
        try:
            parts = msg.topic.split('/')
            gid, kind = parts[2], '/'.join(parts[4:])
            if gid not in self.registry or not msg.payload:
                return
            d = json.loads(msg.payload)
            if not isinstance(d, dict):
                raise ValueError('not a JSON object')
            self.messages.add(gid, 'in', kind, self._describe(gid, kind, d) + (' (kept by the broker)' if msg.retain else ''), msg.payload)
            with self._lock:
                self._handle(gid, kind, d, msg.retain)
        except Exception as e:                 # a bad message must never stop the client
            if gid in self.registry:
                self.messages.add(gid, 'in', 'bad', f'Message not accepted: {e}', msg.payload)
            if time.time() - self._bad.get(gid, 0) > 60:
                self._bad[gid] = time.time()
                self.log_event('warning', 'mqtt', f'Bad MQTT message on {msg.topic[:120]}: {str(e)[:150]}',
                               gateway_id=gid if gid in self.registry else None)
        else:
            self.on_change()

    def _describe(self, gid, kind, d):
        """One line for the message popup."""
        try:
            lg = self._l.get(gid)
            names = {i: p['point_name'] for i, p in lg.meta['points'].items()} if lg and lg.meta else {}
            if kind == 'values':
                return values_text(d['values'], names, d.get('full'))
            if kind == 'ack':
                name = names.get(d.get('point_id')) or f"point {d.get('point_id')}"
                return f"{name}: written, value {d.get('value')}" if d.get('ok') else f"{name}: FAILED: {d.get('message')}"
            if kind == 'status':
                return 'Logger online' if d.get('online') else 'Logger offline'
            if kind == 'hb':
                return f"{d.get('points')} points, {d.get('status')}"
            return f"Point list ({len(d['points'])} points)" if kind == 'meta' else kind
        except Exception:
            return kind

    def _handle(self, gid, kind, d, retained):
        lg = self._l.setdefault(gid, _Logger())
        if kind == 'status':
            lg.online = d.get('online') is True
            if not lg.online:
                return
        if not retained:
            lg.last_rx, lg.last_seen = time.monotonic(), datetime.now()
            lg.online = True
        if kind == 'status':
            if not retained:
                self._send_time()
        elif kind == 'meta':
            lg.meta = clean_meta(d)
            keep = lg.meta['points']
            lg.values = {k: v for k, v in lg.values.items() if k in keep}
            self._dirty = True
        elif kind == 'hb':
            lg.status_text = _text(d.get('status'))
        elif kind == 'values':
            self._values(gid, lg, d)
        elif kind == 'ack':
            self._ack(gid, lg, d)

    def _values(self, gid, lg, d):
        sid, seq = _text(d.get('sid'), 64), _int(d.get('seq'), 0, 2**53)
        if sid == lg.sid:
            if seq <= lg.seq:
                return                          # resent after a reconnect: older than what we have
            if seq > lg.seq + 1:
                self._ask_snapshot(gid)
        lg.sid, lg.seq = sid, seq
        for pid, value, ts in d['values']:
            lg.values[_int(pid, 0)] = (_num(value), _when(ts))
        self._dirty = True
        if lg.meta is None:
            self._ask_snapshot(gid)

    def _ack(self, gid, lg, d):
        wid, late = d.get('id'), False
        w = next((w for w in self._pending.values() if w['id'] == wid and w['gid'] == gid), None)
        if w is None:
            w, late = self._late.pop(wid, None), True
            if w is None or w['gid'] != gid:
                return
        else:
            del self._pending[(gid, w['pid'])]
        ok, text = d.get('ok') is True, _text(d.get('message'), 200) or ''
        if d.get('value') is not None:
            value = _num(d['value'])
            lg.values[w['pid']] = (value, _when(d.get('value_ts')) or datetime.now())
            if ok:
                text = f'{value:g}'
        status = ('OK ' if ok else 'FAILED: ') + text + (' (late answer)' if late else '')
        lg.results[w['pid']] = (status, datetime.now())
        self._dirty = True
        ms = int((time.monotonic() - w['at']) * 1000)
        self._later('info' if ok else 'warning', f"Write to {w['label']}: {status} after {ms} ms "
                                                 f"(requested by {w['source']}{' ' + w['username'] if w['username'] else ''})", w)

    def _later(self, level, message, w):
        """Log outside the link's lock (the event log writes to SQLite)."""
        threading.Thread(target=self.log_event, args=(level, 'write', message),
                         kwargs={'gateway_id': w['gid'], 'username': w['username']}, daemon=True).start()

    # ---------------- sending ----------------
    def _publish(self, topic, payload, qos=1, expiry=None, text=''):
        c = self._client
        if not c or not self.connected:
            return False
        props = None
        if expiry:
            props = Properties(PacketTypes.PUBLISH)
            props.MessageExpiryInterval = expiry
        body = json.dumps(payload)
        if c.publish(topic, body, qos=qos, properties=props).rc != mqtt.MQTT_ERR_SUCCESS:
            return False
        kind = topic.rsplit('/', 1)[1]
        if kind == 'time':                         # goes to every logger that is connected
            for gid in [g for g in list(self._l) if self._online(g, 0)]:
                self.messages.add(gid, 'out', kind, text, body)
        else:
            gid = topic.split('/')[2]
            self.messages.add(gid, 'out', kind, text + ('' if self._online(gid, 0) else ' (logger offline)'), body)
        return True

    def _send_time(self):
        self._publish(f'{ROOT}/rc/time', {'ts': int(time.time() * 1000)}, qos=0, text='Clock of Flxin RC')

    def _ask_snapshot(self, gid):
        lg = self._l.setdefault(gid, _Logger())
        if time.monotonic() - lg.snapshot_asked > 5:
            lg.snapshot_asked = time.monotonic()
            self._publish(f'{ROOT}/{gid}/down/cmd', {'cmd': 'snapshot'}, text='Send all values')

    def is_pending(self, gid, pid):
        return (gid, pid) in self._pending

    def request_write(self, gid, pid, value, source, username, label):
        with self._lock:
            if not self.connected:
                raise WriteRejected('database', 'The MQTT broker is not connected')
            if not self._online(gid, 0):
                raise WriteRejected('offline', 'The logger is offline; write not sent')
            if (gid, pid) in self._pending:
                raise WriteRejected('busy', 'A write to this point is still waiting for the logger')
            w = {'id': uuid.uuid4().hex, 'gid': gid, 'pid': pid, 'value': value, 'at': time.monotonic(),
                 'source': source, 'username': username, 'label': label}
            self._pending[(gid, pid)] = w
            ok = self._publish(f'{ROOT}/{gid}/down/write',
                               {'id': w['id'], 'point_id': pid, 'value': value, 'ts': int(time.time() * 1000),
                                'ttl_ms': WRITE_TTL_MS}, expiry=WRITE_TTL_MS // 1000,
                               text=f"Set {label.rsplit(' / ', 1)[-1]} to {value:g} ({source}{' ' + username if username else ''})")
            if not ok:
                del self._pending[(gid, pid)]
                raise WriteRejected('database', 'The MQTT broker did not take the write')
            self._l[gid].results[pid] = (f"PENDING {value:g} ({source}{' ' + username if username else ''})", datetime.now())

    # ---------------- housekeeping ----------------
    def _ticker(self, stop):
        last_time, last_cache = 0.0, time.monotonic()
        while not stop.wait(0.5):
            try:
                now = time.monotonic()
                if now - last_time >= TIME_EVERY:
                    last_time = now
                    self._send_time()
                    if self.connected:
                        self.last_ok = datetime.now()
                changed = False
                with self._lock:
                    for k, w in list(self._pending.items()):
                        if now - w['at'] > ACK_TIMEOUT:
                            del self._pending[k]
                            self._late[w['id']] = w
                            while len(self._late) > 200:
                                self._late.popitem(last=False)
                            status = 'FAILED: no answer from the logger (the value may have been written)'
                            self._l.setdefault(w['gid'], _Logger()).results[w['pid']] = (status, datetime.now())
                            self._later('warning', f"Write to {w['label']}: {status}", w)
                            changed = True
                    for gid in self._l:
                        on = self._online(gid, 0)
                        if self._was_online.get(gid) != on:
                            self._was_online[gid] = on
                            changed = True
                if changed:
                    self.on_change()
                if now - last_cache > CACHE_EVERY:
                    last_cache = now
                    self._save_cache()
            except Exception as e:
                self.log_event('error', 'mqtt', f'MQTT housekeeping error: {e}')

    # ---------------- state for the monitor ----------------
    def _limit(self, lg, override):
        return override or 3 * (lg.meta or {}).get('heartbeat_s', 10) + 5

    def _online(self, gid, override):
        lg = self._l.get(gid)
        return bool(self.connected and lg and lg.online and lg.last_rx is not None
                    and time.monotonic() - lg.last_rx <= self._limit(lg, override))

    def build(self, offline_after=0):
        loggers, points = {}, {}
        with self._lock:
            for gid, reg in sorted(self.registry.items()):
                lg = self._l.get(gid) or _Logger()
                meta = lg.meta or {'points': {}, 'heartbeat_s': 10}
                name = reg['name'] or meta.get('gateway_name') or gid
                val_ts = [v[1] for k, v in lg.values.items() if v[1] and k in meta['points']]
                wr_ts = [r[1] for r in lg.results.values()]
                loggers[gid] = {
                    'gateway_id': gid, 'name': name, 'description': reg.get('description') or '', 'registered': True,
                    'created_at': fmt(reg.get('created_at')), 'online': self._online(gid, offline_after),
                    'last_seen': fmt(lg.last_seen), 'received_at': fmt(lg.last_seen),
                    'last_seen_ago': int(time.monotonic() - lg.last_rx) if lg.last_rx is not None else None,
                    'interval': meta['heartbeat_s'], 'offline_after': self._limit(lg, offline_after),
                    'status': lg.status_text, 'points': len(meta['points']),
                    'writable_points': sum(1 for p in meta['points'].values() if p['writable']),
                    'devices': len({p['device_id'] for p in meta['points'].values()}),
                    'pending_writes': sum(1 for k in self._pending if k[0] == gid),
                    'last_data': fmt(max(val_ts)) if val_ts else None, 'last_write': fmt(max(wr_ts)) if wr_ts else None,
                    'db_unreachable': False, 'has_password': bool(reg.get('password_hash')),
                }
                for pid, m in meta['points'].items():
                    value, ts = lg.values.get(pid, (None, None))
                    status, wts = lg.results.get(pid, (None, None))
                    w = self._pending.get((gid, pid))
                    p = dict(m, key=f'{gid}:{pid}', gateway_id=gid, logger_name=name, point_id=pid,
                             rc_write=1 if w else 0, write_status=status, write_ts=fmt(wts), updated_at=fmt(ts),
                             value=value, value_ts=fmt(ts), pending_value=w['value'] if w else None)
                    p['is_bool'] = is_bool_point(p)
                    points[p['key']] = p
        return loggers, points
