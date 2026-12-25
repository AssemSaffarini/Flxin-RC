"""Local settings of Flxin RC, kept in instance/rc_config.json.

The PostgreSQL connection lives here (not in a database), so the RC can start
and show its settings page even when the database is unreachable.

Environment variables (used by Docker) give the starting values; once settings are
saved from the GUI, the saved file wins:
  RC_INSTANCE_DIR, RC_DB_HOST, RC_DB_PORT, RC_DB_NAME, RC_DB_USER, RC_DB_PASSWORD,
  RC_DB_SSLMODE, RC_DB_URL, RC_OPC_PORT, RC_OPC_USERNAME, RC_OPC_PASSWORD, RC_WEB_PORT, RC_MODBUS_PORT
"""
import copy
import json
import os
import threading
from urllib.parse import quote_plus

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.environ.get('RC_INSTANCE_DIR') or os.path.join(BASE_DIR, 'instance')
CONFIG_PATH = os.path.join(INSTANCE_DIR, 'rc_config.json')

DEFAULTS = {
    # how the loggers reach Flxin RC: 'database' (shared PostgreSQL) or 'mqtt' (mqtt_link.py). Only one runs.
    'data_source': 'database',
    'mqtt': {'port': 1883, 'ws_port': 9001, 'ws_host': '127.0.0.1',
             'lan_enabled': False, 'lan_port': 9002},     # loggers on the same network, without Cloudflare
    'db': {
        # 'builtin' = the PostgreSQL container that runs next to Flxin RC (docker compose),
        # 'custom'  = any other PostgreSQL (fields below or connection_string)
        'mode': 'custom',
        'builtin': {'host': '', 'port': 5432, 'database': 'flxinrc', 'username': 'flxinrc', 'password': 'flxinrc',
                    'public_port': 5432},
        'host': '127.0.0.1',
        'port': 5432,
        'database': 'flxin_rc',
        'username': 'postgres',
        'password': '',
        'sslmode': 'prefer',
        # Optional full SQLAlchemy URL; when set it is used instead of the fields above
        'connection_string': '',
    },
    'monitor_interval_seconds': 5,
    # 0 = automatic: 3 x the logger's heartbeat + 10 s
    'offline_after_seconds': 0,
    'require_logger_online_for_writes': True,
    'opc': {
        'enabled': True,
        'host': '0.0.0.0',
        'port': 4840,
        'path': 'flxinrc',
        'server_name': 'Flxin RC OPC UA Server',
        'namespace_uri': 'urn:flxin:rc',
        'username': '',
        'password': '',
        'allow_writes': True,
    },
    'modbus': {
        'enabled': True,
        'host': '0.0.0.0',
        'port': 502,
        'word_order': 'ABCD',       # ABCD = high word first, CDAB = low word first
        'allow_writes': True,
    },
    'web_port': 8080,
    'event_retention': 50000,
    # Remote access through a Cloudflare Tunnel (see cloudflare_tunnel.py)
    'remote_access': {
        'enabled': False,
        'mode': 'api',              # 'api' or 'token'
        'api_token': '',
        'account_id': '', 'zone_id': '', 'domain': '', 'subdomain': '', 'hostname': '',
        'local_service': '',        # empty = http://localhost:<web_port>
        'tunnel_id': '', 'tunnel_name': '', 'tunnel_token': '', 'dns_record_id': '',
        'access_enabled': False, 'access_emails': '', 'access_app_id': '', 'access_policy_id': '',
        # publish the built-in PostgreSQL on its own subdomain (loggers use cloudflared access tcp)
        'db_enabled': False, 'db_subdomain': 'db', 'db_hostname': '', 'db_dns_record_id': '',
        # publish the MQTT broker (WebSockets) for the loggers
        'mqtt_enabled': False, 'mqtt_subdomain': 'mqtt', 'mqtt_hostname': '', 'mqtt_dns_record_id': '',
        'install_id': '',           # random id so the tunnel name is unique per RC install
        'connected_at': '', 'last_error': '',
    },
}

_ENV = {  # env var -> (section, key, type)
    'RC_DB_HOST': ('db', 'host', str), 'RC_DB_PORT': ('db', 'port', int), 'RC_DB_NAME': ('db', 'database', str),
    'RC_DB_USER': ('db', 'username', str), 'RC_DB_PASSWORD': ('db', 'password', str),
    'RC_DB_SSLMODE': ('db', 'sslmode', str), 'RC_DB_URL': ('db', 'connection_string', str),
    'RC_OPC_PORT': ('opc', 'port', int), 'RC_OPC_USERNAME': ('opc', 'username', str),
    'RC_OPC_PASSWORD': ('opc', 'password', str), 'RC_WEB_PORT': (None, 'web_port', int),
    'RC_MODBUS_PORT': ('modbus', 'port', int), 'RC_MQTT_LAN_PORT': ('mqtt', 'lan_port', int),
}
_ENV_BUILTIN = {  # the built-in PostgreSQL container (set by docker-compose.yml)
    'RC_BUILTIN_DB_HOST': ('host', str), 'RC_BUILTIN_DB_PORT': ('port', int), 'RC_BUILTIN_DB_NAME': ('database', str),
    'RC_BUILTIN_DB_USER': ('username', str), 'RC_BUILTIN_DB_PASSWORD': ('password', str),
    'RC_BUILTIN_DB_PUBLIC_PORT': ('public_port', int),
}
DEFAULT_BUILTIN_PASSWORD = 'flxinrc'


def _defaults():
    out = copy.deepcopy(DEFAULTS)
    for var, (section, key, typ) in _ENV.items():
        val = os.environ.get(var)
        if val is None or val == '':
            continue
        try:
            (out[section] if section else out)[key] = typ(val)
        except ValueError:
            pass
    for var, (key, typ) in _ENV_BUILTIN.items():
        val = os.environ.get(var)
        if val:
            try:
                out['db']['builtin'][key] = typ(val)
            except ValueError:
                pass
    # a fresh install inside docker compose starts on the built-in database
    if out['db']['builtin']['host']:
        out['db']['mode'] = 'builtin'
    return out


def mqtt_settings():
    """Broker settings. In Docker the network port is the one docker-compose.yml publishes, so the
    environment wins over a saved value."""
    out = dict(load()['mqtt'])
    fixed = os.environ.get('RC_MQTT_LAN_PORT', '')
    out['lan_port_fixed'] = fixed.isdigit()
    if out['lan_port_fixed']:
        out['lan_port'] = int(fixed)
    return out


def builtin_available(cfg=None):
    return bool((cfg or load())['db']['builtin'].get('host'))


_lock = threading.RLock()


def _merge(base, override):
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load():
    with _lock:
        data = {}
        if os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            except (OSError, ValueError):
                data = {}
        # settings saved before the built-in database existed keep using their own database
        if data.get('db') and 'mode' not in data['db']:
            data['db']['mode'] = 'custom'
        return _merge(_defaults(), data)


def save(cfg):
    with _lock:
        os.makedirs(INSTANCE_DIR, exist_ok=True)
        tmp = CONFIG_PATH + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, indent=2)
        os.replace(tmp, CONFIG_PATH)


def update(section, values):
    """Update one section (or a top-level key when section is None) and save."""
    with _lock:
        cfg = load()
        if section:
            cfg[section].update(values)
        else:
            cfg.update(values)
        save(cfg)
        return cfg


def normalize_url(url):
    """Connection strings copied from providers (Neon, Supabase, Heroku...) start with
    postgres:// or postgresql://, which SQLAlchemy maps to psycopg2. Flxin RC ships psycopg 3."""
    for prefix in ('postgresql://', 'postgres://', 'postgresql+psycopg2://'):
        if url.startswith(prefix):
            return 'postgresql+psycopg://' + url[len(prefix):]
    return url


def effective_db(db_cfg):
    """The connection fields actually used: the built-in database or the custom ones."""
    if db_cfg.get('mode') == 'builtin' and (db_cfg.get('builtin') or {}).get('host'):
        b = db_cfg['builtin']
        return {'host': b['host'], 'port': b.get('port') or 5432, 'database': b['database'], 'username': b['username'],
                'password': b.get('password') or '', 'sslmode': 'disable', 'connection_string': ''}
    return db_cfg


def database_url(db_cfg):
    db_cfg = effective_db(db_cfg)
    if (db_cfg.get('connection_string') or '').strip():
        return normalize_url(db_cfg['connection_string'].strip())
    user = quote_plus(db_cfg.get('username') or '')
    pwd = quote_plus(db_cfg.get('password') or '')
    auth = f"{user}:{pwd}@" if pwd else f"{user}@"
    url = f"postgresql+psycopg://{auth}{db_cfg.get('host')}:{int(db_cfg.get('port') or 5432)}/{db_cfg.get('database')}"
    if db_cfg.get('sslmode'):
        url += f"?sslmode={db_cfg['sslmode']}"
    return url


def masked_url(db_cfg):
    """The URL with the password hidden, for logs and the GUI."""
    from sqlalchemy.engine import make_url
    try:
        return make_url(database_url(db_cfg)).render_as_string(hide_password=True)
    except Exception:
        return '(invalid connection string)'
