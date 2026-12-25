"""Flxin RC (Flxin Remote Connect)

Web GUI + OPC UA server on top of the PostgreSQL database that Flxin DL101 loggers sync with.
Run:  python app.py      (web GUI on http://<pc>:8080, OPC UA on opc.tcp://<pc>:4840/flxinrc)
"""
import json
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError, CSRFProtect

import cloudflare_tunnel
import config_store
from local_models import EventLog, MqttLogger, User, db
from monitor import Monitor, WriteRejected
from modbus_server import RCModbusServer
import mqtt_link as mqtt_link_mod
import net_config
from opc_server import RCOpcServer
from remote_db import RemoteDB, TablesNotReady

APP_NAME = 'Flxin RC'
APP_FULL_NAME = 'Flxin Remote Connect'
APP_VERSION = '1.0'

os.makedirs(config_store.INSTANCE_DIR, exist_ok=True)


def _secret_key():
    path = os.path.join(config_store.INSTANCE_DIR, 'secret_key')
    if not os.path.exists(path):
        with open(path, 'w') as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_secret_key(),
    SQLALCHEMY_DATABASE_URI='sqlite:///' + os.path.join(config_store.INSTANCE_DIR, 'rc_local.db').replace('\\', '/'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)
db.init_app(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('flxin-rc')

_event_lock = threading.Lock()
_event_count = 0


def log_event(level, category, message, gateway_id=None, username=None):
    """Record an event in the local event log (safe from any thread)."""
    global _event_count
    getattr(log, 'warning' if level == 'warning' else level if level in ('info', 'error') else 'info')(
        f'[{category}] {message}')
    try:
        with _event_lock, app.app_context():
            db.session.add(EventLog(level=level, category=category, gateway_id=gateway_id,
                                    username=username, message=message[:2000]))
            db.session.commit()
            _event_count += 1
            if _event_count % 500 == 0:
                keep = int(config_store.load().get('event_retention') or 50000)
                cutoff = db.session.query(EventLog.id).order_by(EventLog.id.desc()).offset(keep).limit(1).scalar()
                if cutoff:
                    EventLog.query.filter(EventLog.id <= cutoff).delete()
                    db.session.commit()
    except Exception as e:
        log.error(f'Could not store event: {e}')


remote = RemoteDB()
monitor = Monitor(remote, log_event)


def _mqtt_users():
    with app.app_context():
        return {r.gateway_id: {'name': r.name, 'description': r.description, 'created_at': r.created_at,
                               'password_hash': r.password_hash} for r in MqttLogger.query.all()}


mqtt_link = mqtt_link_mod.MqttLink(log_event, monitor.refresh_now, _mqtt_users)
monitor.link = mqtt_link
monitor.messages = mqtt_link.messages
opc = RCOpcServer(monitor, log_event)
modbus = RCModbusServer(monitor, log_event)
net_changer = net_config.NetworkChanger(log_event)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if current_user.role not in roles:
                if request.path.startswith('/api/'):
                    return jsonify({'success': False, 'error': 'Not allowed for your role'}), 403
                flash('You do not have permission for that action', 'danger')
                return redirect(url_for('dashboard'))
            return fn(*a, **kw)
        return wrapper
    return deco


@app.context_processor
def inject_globals():
    return {'APP_NAME': APP_NAME, 'APP_FULL_NAME': APP_FULL_NAME, 'APP_VERSION': APP_VERSION,
            'rc_state': monitor.state, 'opc_status': opc.status, 'modbus_status': modbus.status}


@app.errorhandler(CSRFError)
def csrf_error(e):
    if request.path.startswith('/api/'):
        return jsonify({'success': False, 'error': 'Missing or invalid CSRF token'}), 400
    flash('Your session expired, please try again', 'warning')
    return redirect(request.referrer or url_for('dashboard'))


# ---------------------------------------------------------------- auth
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(request.form.get('password') or ''):
            login_user(user)
            log_event('info', 'auth', f"User '{username}' logged in from {request.remote_addr}", username=username)
            if user.must_change_password:
                flash('Please change the default password', 'warning')
                return redirect(url_for('account'))
            return redirect(request.args.get('next') if (request.args.get('next') or '').startswith('/') else url_for('dashboard'))
        log_event('warning', 'auth', f"Failed login for '{username}' from {request.remote_addr}", username=username or None)
        flash('Invalid username or password', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    log_event('info', 'auth', f"User '{current_user.username}' logged out", username=current_user.username)
    logout_user()
    return redirect(url_for('login'))


@app.route('/account', methods=['GET', 'POST'])
@login_required
def account():
    if request.method == 'POST':
        cur, new, confirm = (request.form.get(k) or '' for k in ('current_password', 'new_password', 'confirm_password'))
        if not current_user.check_password(cur):
            flash('Current password is wrong', 'danger')
        elif len(new) < 6:
            flash('The new password must have at least 6 characters', 'danger')
        elif new != confirm:
            flash('The new passwords do not match', 'danger')
        else:
            current_user.set_password(new)
            current_user.must_change_password = False
            db.session.commit()
            log_event('info', 'auth', f"User '{current_user.username}' changed their password", username=current_user.username)
            flash('Password changed', 'success')
            return redirect(url_for('dashboard'))
    return render_template('account.html')


@app.route('/users', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def users():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add':
            username = (request.form.get('username') or '').strip()
            password = request.form.get('password') or ''
            role = request.form.get('role') if request.form.get('role') in ('admin', 'operator', 'viewer') else 'viewer'
            if not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}', username):
                flash('Username: 3-40 letters, digits, _ . -', 'danger')
            elif len(password) < 6:
                flash('Password must have at least 6 characters', 'danger')
            elif User.query.filter_by(username=username).first():
                flash('That username exists already', 'danger')
            else:
                u = User(username=username, role=role)
                u.set_password(password)
                db.session.add(u)
                db.session.commit()
                log_event('info', 'auth', f"User '{username}' ({role}) created", username=current_user.username)
                flash(f"User '{username}' created", 'success')
        elif action == 'delete':
            u = db.session.get(User, int(request.form.get('user_id') or 0))
            if u and u.id != current_user.id:
                if u.role == 'admin' and User.query.filter_by(role='admin').count() <= 1:
                    flash('You cannot delete the last admin', 'danger')
                else:
                    db.session.delete(u)
                    db.session.commit()
                    log_event('info', 'auth', f"User '{u.username}' deleted", username=current_user.username)
                    flash(f"User '{u.username}' deleted", 'success')
        elif action == 'reset':
            u = db.session.get(User, int(request.form.get('user_id') or 0))
            password = request.form.get('password') or ''
            if u and len(password) >= 6:
                u.set_password(password)
                u.must_change_password = u.id != current_user.id
                db.session.commit()
                log_event('info', 'auth', f"Password of '{u.username}' reset", username=current_user.username)
                flash(f"Password of '{u.username}' reset", 'success')
            else:
                flash('Password must have at least 6 characters', 'danger')
        return redirect(url_for('users'))
    return render_template('users.html', users=User.query.order_by(User.username).all())


# ---------------------------------------------------------------- dashboard / loggers
@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')


@app.route('/loggers/<gateway_id>')
@login_required
def logger_detail(gateway_id):
    lg = monitor.state['loggers'].get(gateway_id)
    if lg is None:
        flash('Logger not found', 'warning')
        return redirect(url_for('dashboard'))
    events = (EventLog.query.filter_by(gateway_id=gateway_id).order_by(EventLog.id.desc()).limit(50).all())
    return render_template('logger.html', lg=lg, gateway_id=gateway_id, events=events)


@app.route('/loggers/add', methods=['POST'])
@login_required
@role_required('admin')
def add_logger():
    gid = (request.form.get('gateway_id') or '').strip()
    name = (request.form.get('name') or '').strip() or gid
    desc = (request.form.get('description') or '').strip()
    if not _check_gateway_id(gid):
        flash('Gateway ID: up to 64 letters, digits, _ or - (copy it from the logger: Flxin RC Connection page)', 'danger')
        return redirect(url_for('dashboard'))
    try:
        if _mqtt_mode():
            _mqtt_add_logger(gid, name, desc)
            mqtt_link.reload_users()
            log_event('info', 'logger', f"Logger '{name}' ({gid}) registered", gateway_id=gid, username=current_user.username)
            return redirect(url_for('logger_connection', setup=gid))
        remote.add_gateway(gid, name, desc, datetime.now().replace(microsecond=0))
        log_event('info', 'logger', f"Logger '{name}' ({gid}) registered", gateway_id=gid, username=current_user.username)
        flash(f"Logger '{name}' registered. It starts syncing at its next heartbeat.", 'success')
        monitor.refresh_now()
    except ValueError as e:
        flash(str(e), 'warning')
    except Exception as e:
        flash(f'Database error: {str(e).splitlines()[0]}', 'danger')
    return redirect(url_for('dashboard'))


@app.route('/loggers/<gateway_id>/edit', methods=['POST'])
@login_required
@role_required('admin')
def edit_logger(gateway_id):
    name = (request.form.get('name') or '').strip() or gateway_id
    desc = (request.form.get('description') or '').strip()
    try:
        if _mqtt_mode():
            lg = db.session.get(MqttLogger, gateway_id)
            if lg:
                lg.name, lg.description = name, desc
                db.session.commit()
                mqtt_link.reload_users()
        else:
            remote.update_gateway(gateway_id, name, desc)
        log_event('info', 'logger', f"Logger {gateway_id} renamed to '{name}'", gateway_id=gateway_id, username=current_user.username)
        flash('Logger updated', 'success')
        monitor.refresh_now()
    except Exception as e:
        flash(f'Database error: {str(e).splitlines()[0]}', 'danger')
    return redirect(url_for('logger_detail', gateway_id=gateway_id))


@app.route('/loggers/<gateway_id>/delete', methods=['POST'])
@login_required
@role_required('admin')
def delete_logger(gateway_id):
    purge = request.form.get('purge') == 'on'
    try:
        if _mqtt_mode():
            MqttLogger.query.filter_by(gateway_id=gateway_id).delete()
            db.session.commit()
            mqtt_link.reload_users()
        else:
            remote.delete_gateway(gateway_id, purge_data=purge)
        mqtt_link.messages.drop(gateway_id)
        log_event('warning', 'logger', f"Logger {gateway_id} unregistered{' and its data deleted' if purge else ''}",
                  gateway_id=gateway_id, username=current_user.username)
        flash('Logger removed. It can no longer connect to Flxin RC.', 'success')
        monitor.refresh_now()
    except Exception as e:
        flash(f'Database error: {str(e).splitlines()[0]}', 'danger')
    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------- JSON API (GUI live updates + writes)
@app.route('/api/state')
@login_required
def api_state():
    st = monitor.state
    return jsonify({'db': st['db'], 'refreshed_at': st['refreshed_at'], 'opc': opc.status, 'modbus': modbus.status,
                    'loggers': sorted(st['loggers'].values(), key=lambda l: (not l['online'], l['name'].lower()))})


@app.route('/api/loggers/<gateway_id>/points')
@login_required
def api_logger_points(gateway_id):
    st = monitor.state
    pts = [p for p in st['points'].values() if p['gateway_id'] == gateway_id]
    pts.sort(key=lambda p: ((p['device_name'] or '').lower(), p['point_id']))
    return jsonify({'logger': st['loggers'].get(gateway_id), 'points': pts, 'db': st['db'],
                    'refreshed_at': st['refreshed_at']})


@app.route('/api/write', methods=['POST'])
@login_required
@role_required('admin', 'operator')
def api_write():
    data = request.get_json(silent=True) or {}
    try:
        msg = monitor.submit_write(str(data.get('gateway_id')), int(data.get('point_id')), data.get('value'),
                                   source='Web', username=current_user.username)
        return jsonify({'success': True, 'message': msg})
    except WriteRejected as e:
        code = {'unknown': 404, 'invalid': 400, 'offline': 409, 'busy': 409, 'database': 503}.get(e.kind, 403)
        return jsonify({'success': False, 'error': str(e)}), code
    except (TypeError, ValueError):
        return jsonify({'success': False, 'error': 'gateway_id, point_id and value are required'}), 400


@app.route('/api/events')
@login_required
def api_events():
    after = request.args.get('after', type=int, default=0)
    q = EventLog.query.filter(EventLog.id > after)
    if request.args.get('gateway_id'):
        q = q.filter_by(gateway_id=request.args['gateway_id'])
    rows = q.order_by(EventLog.id.desc()).limit(200).all()
    return jsonify([r.as_dict() for r in reversed(rows)])


# ---------------------------------------------------------------- events page
@app.route('/events')
@login_required
def events():
    q = EventLog.query
    f = {k: (request.args.get(k) or '').strip() for k in ('level', 'category', 'gateway_id', 'search')}
    if f['level']:
        q = q.filter_by(level=f['level'])
    if f['category']:
        q = q.filter_by(category=f['category'])
    if f['gateway_id']:
        q = q.filter_by(gateway_id=f['gateway_id'])
    if f['search']:
        q = q.filter(EventLog.message.ilike(f"%{f['search']}%"))
    page = max(1, request.args.get('page', type=int, default=1))
    per_page = 100
    total = q.count()
    rows = q.order_by(EventLog.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
    return render_template('events.html', rows=rows, f=f, page=page, pages=max(1, (total + per_page - 1) // per_page),
                           total=total, loggers=monitor.state['loggers'])


# ---------------------------------------------------------------- settings
@app.route('/settings/database', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def database_settings():
    cfg = config_store.load()
    if request.method == 'POST':
        f = request.form
        try:
            port = int(f.get('port') or 5432)
            interval = int(f.get('monitor_interval_seconds') or 5)
            offline_after = int(f.get('offline_after_seconds') or 0)
        except ValueError:
            flash('Port and intervals must be whole numbers', 'danger')
            return redirect(url_for('database_settings'))
        if not (1 <= interval <= 3600) or not (0 <= offline_after <= 86400):
            flash('Refresh must be 1-3600 s and offline time 0-86400 s', 'danger')
            return redirect(url_for('database_settings'))
        new_db = {'host': (f.get('host') or '').strip(), 'port': port, 'database': (f.get('database') or '').strip(),
                  'username': (f.get('username') or '').strip(), 'sslmode': f.get('sslmode') or 'prefer',
                  'connection_string': (f.get('connection_string') or '').strip(),
                  # keep the stored password when the field is left empty
                  'password': f.get('password') if f.get('password') else cfg['db'].get('password', '')}
        if f.get('clear_password') == 'on':
            new_db['password'] = ''
        new_db['mode'] = 'builtin' if f.get('db_mode') == 'builtin' and config_store.builtin_available(cfg) else 'custom'
        if new_db['mode'] == 'builtin':   # keep the custom fields as they were
            new_db = {'mode': 'builtin'}
        cfg['db'].update(new_db)
        cfg['monitor_interval_seconds'] = interval
        cfg['offline_after_seconds'] = offline_after
        cfg['require_logger_online_for_writes'] = f.get('require_logger_online_for_writes') == 'on'
        config_store.save(cfg)
        log_event('info', 'database', f"Database settings changed ({config_store.masked_url(cfg['db'])})",
                  username=current_user.username)
        flash('Database settings saved', 'success')
        monitor.refresh_now()
        return redirect(url_for('database_settings'))
    b = cfg['db']['builtin']
    return render_template('database.html', cfg=cfg, masked=config_store.masked_url(cfg['db']),
                           builtin_available=config_store.builtin_available(cfg),
                           builtin_default_pw=b.get('password') == config_store.DEFAULT_BUILTIN_PASSWORD,
                           pc_host=request.host.rsplit(':', 1)[0].strip('[]'),
                           db_hostname=cfg['remote_access'].get('db_hostname') if cfg['remote_access'].get('db_enabled') else '')


@app.route('/settings/database/builtin-password', methods=['POST'])
@login_required
@role_required('admin')
def database_builtin_password():
    """Change the password of the built-in database user (ALTER ROLE) and store it."""
    cfg = config_store.load()
    b = cfg['db']['builtin']
    new = request.form.get('new_password') or ''
    if not config_store.builtin_available(cfg):
        flash('There is no built-in database in this installation', 'danger')
    elif len(new) < 8 or new != (request.form.get('confirm_password') or ''):
        flash('The new password must be at least 8 characters and both entries must match', 'danger')
    elif new == config_store.DEFAULT_BUILTIN_PASSWORD:
        flash('Choose a password other than the default', 'danger')
    else:
        try:
            import psycopg
            from psycopg import sql
            with psycopg.connect(host=b['host'], port=int(b.get('port') or 5432), dbname=b['database'],
                                 user=b['username'], password=b.get('password') or '', connect_timeout=8) as conn:
                conn.execute(sql.SQL('ALTER ROLE {} WITH PASSWORD {}').format(sql.Identifier(b['username']),
                                                                               sql.Literal(new)))
            b['password'] = new
            config_store.save(cfg)
            log_event('info', 'database', f"Built-in database password changed (user {b['username']})",
                      username=current_user.username)
            flash('Password changed. Update the password in the SQL Integration page of every logger that uses '
                  'this database.', 'success')
            monitor.refresh_now()
        except Exception as e:
            flash(f'Could not change the password: {str(e).strip().splitlines()[0] if str(e).strip() else e}', 'danger')
    return redirect(url_for('database_settings'))


@app.route('/settings/database/test', methods=['POST'])
@login_required
@role_required('admin')
def database_test():
    cfg = config_store.load()
    data = request.get_json(silent=True) or {}
    db_cfg = dict(cfg['db'])
    for k in ('host', 'port', 'database', 'username', 'sslmode', 'connection_string'):
        if k in data:
            db_cfg[k] = data[k]
    if data.get('password'):
        db_cfg['password'] = data['password']
    if data.get('db_mode') in ('builtin', 'custom'):
        db_cfg['mode'] = data['db_mode']
    try:
        info = RemoteDB.test(config_store.database_url(db_cfg))
        return jsonify({'success': True, 'message': f'Connected: {info}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__})


# ---- build tables (runs in the background; the Database page shows its steps in a popup)
_build_lock = threading.Lock()
_build_job = {'id': 0, 'running': False, 'success': None, 'error': None, 'steps': [], 'started': None,
              'finished': None, 'username': None}


def _build_step(label, status, detail=''):
    steps = _build_job['steps']
    for s in steps:
        if s['label'] == label:
            s.update(status=status, detail=detail)
            return
    steps.append({'label': label, 'status': status, 'detail': detail})


def _run_build(url_masked, username):
    try:
        remote.configure(config_store.database_url(config_store.load()['db']))
        remote.build_tables(_build_step)
        _build_job['success'] = True
        log_event('info', 'database', f'Database tables built ({url_masked})', username=username)
    except Exception as e:
        msg = str(e).strip().splitlines()[0][:300] if str(e).strip() else type(e).__name__
        for s in _build_job['steps']:
            if s['status'] == 'running':
                s.update(status='error', detail=msg)
        _build_job.update(success=False, error=msg)
        log_event('error', 'database', f'Building database tables failed ({url_masked}): {msg}', username=username)
    finally:
        _build_job.update(running=False, finished=datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        monitor.refresh_now()


@app.route('/settings/database/build', methods=['POST'])
@login_required
@role_required('admin')
def database_build():
    cfg = config_store.load()
    with _build_lock:
        if _build_job['running']:
            return jsonify({'success': True, 'job': _build_job})
        _build_job.update(id=_build_job['id'] + 1, running=True, success=None, error=None, steps=[],
                          started=datetime.now().strftime('%Y-%m-%d %H:%M:%S'), finished=None,
                          username=current_user.username)
    threading.Thread(target=_run_build, args=(config_store.masked_url(cfg['db']), current_user.username),
                     name='rc-build-tables', daemon=True).start()
    return jsonify({'success': True, 'job': _build_job})


@app.route('/settings/database/build/status')
@login_required
@role_required('admin')
def database_build_status():
    return jsonify({'success': True, 'job': _build_job})


@app.route('/settings/database/tables')
@login_required
@role_required('admin')
def database_tables():
    """Current state of the Flxin tables in the saved database."""
    try:
        remote.configure(config_store.database_url(config_store.load()['db']))
        infos = remote.inspect_tables()
        return jsonify({'success': True, 'tables': infos,
                        'ready': all(i['exists'] and not i['missing_columns'] for i in infos)})
    except Exception as e:
        msg = str(e).strip().splitlines()[0][:300] if str(e).strip() else type(e).__name__
        return jsonify({'success': False, 'error': msg})


# ---------------------------------------------------------------- logger connection (database or MQTT)
_switch_lock = threading.Lock()


def _mqtt_mode():
    return config_store.load().get('data_source') == 'mqtt'


def _mqtt_address():
    ra = config_store.load()['remote_access']
    return ra.get('mqtt_hostname') if ra.get('mqtt_enabled') else ''


def _mqtt_lan_host():
    """Address of this PC as the browser knows it, for loggers on the same network ('' = unknown)."""
    host = request.host.rsplit(':', 1)[0]
    return host if re.fullmatch(r'\d+(\.\d+){3}', host) and not host.startswith('127.') else ''


def _check_gateway_id(gid):
    # "rc" is a topic of Flxin RC itself
    return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', gid)) and gid.lower() != 'rc'


def _mqtt_add_logger(gid, name, desc):
    if db.session.get(MqttLogger, gid):
        raise ValueError(f'Logger {gid} is already registered')
    db.session.add(MqttLogger(gateway_id=gid, name=name, description=desc))
    db.session.commit()


@app.route('/settings/logger-connection')
@login_required
@role_required('admin')
def logger_connection():
    rows = [{'gateway_id': r.gateway_id, 'name': r.name, 'has_password': bool(r.password_hash), 'mqtt': True,
             'set_at': r.password_set_at} for r in MqttLogger.query.all()]
    if not _mqtt_mode():
        seen = {r['gateway_id'] for r in rows}
        rows += [{'gateway_id': g, 'name': l['name'], 'mqtt': False} for g, l in monitor.state['loggers'].items()
                 if l['registered'] and g not in seen]
    rows.sort(key=lambda r: (r['name'] or r['gateway_id']).lower())
    return render_template('logger_connection.html', source=config_store.load()['data_source'],
                           mqtt_status=mqtt_link.status(), mqtt_address=_mqtt_address(),
                           broker=config_store.mqtt_settings(), lan_host=_mqtt_lan_host(),
                           setup=request.args.get('setup') or '',
                           loggers=rows)


@app.route('/api/logger-connection/source', methods=['POST'])
@login_required
@role_required('admin')
def api_logger_source():
    p = request.get_json(silent=True) or {}
    new = p.get('source')
    if new not in ('database', 'mqtt'):
        return jsonify({'success': False, 'error': 'Choose database or mqtt'}), 400
    if not _switch_lock.acquire(blocking=False):
        return jsonify({'success': False, 'error': 'A change is already running'}), 409
    try:
        old = config_store.load()['data_source']
        if new == old:
            return jsonify({'success': True, 'notes': ['Already selected']})
        if any(x['rc_write'] for x in monitor.state['points'].values()):
            return jsonify({'success': False, 'error': 'Some writes are still waiting for a logger. Try again when '
                                                       'they are finished.'}), 409
        if new == 'mqtt' and not mqtt_link_mod.mosquitto_path():
            return jsonify({'success': False, 'error': 'The MQTT broker (mosquitto) is not installed. Docker: rebuild '
                                                       'the image. Linux PC: run install.sh again.'}), 400
        known = [(g, l['name'], l['description']) for g, l in monitor.state['loggers'].items() if l['registered']]
        notes = []
        if p.get('copy_loggers') and new == 'mqtt':
            n = 0
            for gid, name, desc in known:
                if _check_gateway_id(gid) and not db.session.get(MqttLogger, gid):
                    _mqtt_add_logger(gid, name, desc)
                    n += 1
            notes.append(f'{n} logger(s) copied from the database. Create a password for each one.' if n else
                         'No new loggers to copy from the database.')

        def change():
            config_store.update(None, {'data_source': new})
            try:
                if new == 'mqtt':
                    mqtt_link.start(config_store.mqtt_settings())
                else:
                    mqtt_link.stop()
            except Exception:
                config_store.update(None, {'data_source': old})
                raise
        monitor.switch(change)
        if p.get('copy_loggers') and new == 'database':
            n = 0
            for gid, name, desc in known:
                try:
                    remote.add_gateway(gid, name, desc, datetime.now().replace(microsecond=0))
                    n += 1
                except ValueError:
                    pass                        # already registered there
                except Exception as e:
                    notes.append(f'Loggers could not be copied to the database: {str(e).splitlines()[0][:200]}')
                    break
            if n:
                notes.append(f'{n} logger(s) copied to the database.')
        log_event('warning', 'system', f"Logger connection changed from {old} to {new}", username=current_user.username)
        return jsonify({'success': True, 'notes': notes})
    except Exception as e:
        log_event('error', 'system', f'Changing the logger connection failed: {e}', username=current_user.username)
        return jsonify({'success': False, 'error': str(e)[:300]}), 500
    finally:
        _switch_lock.release()


@app.route('/api/mqtt/broker', methods=['POST'])
@login_required
@role_required('admin')
def api_mqtt_broker():
    """action: save (settings) | restart. New settings that do not work are taken back."""
    p = request.get_json(silent=True) or {}
    old, cfg = config_store.mqtt_settings(), config_store.load()
    fixed = old.pop('lan_port_fixed')
    new = dict(old)
    if p.get('action') == 'save':
        try:
            new.update(lan_enabled=bool(p.get('lan_enabled')), port=int(p.get('port')), ws_port=int(p.get('ws_port')))
            if not fixed:
                new['lan_port'] = int(p.get('lan_port'))
        except (TypeError, ValueError):
            return jsonify({'success': False, 'error': 'Ports must be whole numbers'}), 400
        ports = [new['port'], new['ws_port'], new['lan_port']]
        used = {int(cfg.get('web_port') or 8080): 'the web page', int(cfg['opc'].get('port') or 4840): 'the OPC UA server',
                int(cfg['modbus'].get('port') or 502): 'the Modbus server'}
        if any(not 1024 <= x <= 65535 for x in ports):
            return jsonify({'success': False, 'error': 'Ports must be 1024-65535'}), 400
        if len(set(ports)) != 3:
            return jsonify({'success': False, 'error': 'The three ports must be different'}), 400
        for x in ports:
            if x in used:
                return jsonify({'success': False, 'error': f'Port {x} is used by {used[x]}'}), 400
    elif p.get('action') != 'restart':
        return jsonify({'success': False, 'error': 'Unknown action'}), 400
    elif not mqtt_link.running:
        return jsonify({'success': False, 'error': 'The broker is off. It runs while MQTT is selected.'}), 409
    if not _switch_lock.acquire(blocking=False):
        return jsonify({'success': False, 'error': 'A change is already running'}), 409
    try:
        if mqtt_link.status()['pending_writes']:
            return jsonify({'success': False, 'error': 'Some writes are still waiting for a logger. Try again when they '
                                                       'are finished.'}), 409
        if new != old:
            config_store.update('mqtt', new)
        if mqtt_link.running and (new != old or p['action'] == 'restart'):
            def start():
                monitor.switch(lambda: mqtt_link.start(config_store.mqtt_settings()))
                end = time.time() + 6
                while time.time() < end and mqtt_link.broker.state == 'starting':
                    time.sleep(0.1)
                return mqtt_link.connected
            if not start():
                why = mqtt_link.broker.last_error or 'no answer from the broker'
                if new != old:
                    config_store.update('mqtt', old)
                    start()
                    why += '. The old settings are active again.'
                log_event('error', 'mqtt', f'MQTT broker could not start: {why}', username=current_user.username)
                return jsonify({'success': False, 'error': f'The broker could not start: {why}'}), 500
        note = ''
        if new['ws_port'] != old['ws_port'] and _mqtt_address():
            note = (' The tunnel port changed: ' + ('open Remote Access and press Connect again.'
                    if cfg['remote_access'].get('mode') == 'api' else
                    f"change the route in Cloudflare to http://127.0.0.1:{new['ws_port']}."))
        what = 'settings saved' if p['action'] == 'save' else 'restarted'
        log_event('info', 'mqtt', f'MQTT broker {what}' + (f" (local network: {'port %d' % new['lan_port'] if new['lan_enabled'] else 'off'})"
                                                           if p['action'] == 'save' else ''), username=current_user.username)
        return jsonify({'success': True, 'message': f'Broker {what}.{note}'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)[:300]}), 500
    finally:
        _switch_lock.release()


@app.route('/api/mqtt/status')
@login_required
@role_required('admin')
def api_mqtt_status():
    st = monitor.state['loggers']
    return jsonify(dict(mqtt_link.status(), source=config_store.load()['data_source'], address=_mqtt_address(),
                        loggers={g: {'online': l['online'], 'received_at': l['received_at'], 'ago': l['last_seen_ago'], 'points': l['points']}
                                 for g, l in st.items()}))


@app.route('/api/loggers/<gateway_id>/messages')
@login_required
@role_required('admin')
def api_logger_messages(gateway_id):
    return jsonify({'source': config_store.load()['data_source'], 'messages': mqtt_link.messages.get(gateway_id)})


@app.route('/api/mqtt/log')
@login_required
@role_required('admin')
def api_mqtt_log():
    return jsonify({'log': mqtt_link.broker.log()})


@app.route('/api/mqtt/loggers', methods=['POST'])
@login_required
@role_required('admin')
def api_mqtt_logger():
    """action: password (new one, returned once) | revoke"""
    p = request.get_json(silent=True) or {}
    lg = db.session.get(MqttLogger, str(p.get('gateway_id') or ''))
    if lg is None:
        return jsonify({'success': False, 'error': 'Logger not found'}), 404
    out = {'success': True}
    if p.get('action') == 'password':
        out['password'] = mqtt_link_mod.new_password()
        lg.password_hash, lg.password_set_at = mqtt_link_mod.hash_password(out['password']), datetime.now()
        what = 'new MQTT password created'
    elif p.get('action') == 'revoke':
        lg.password_hash, lg.password_set_at = None, None
        what = 'MQTT login revoked'
    else:
        return jsonify({'success': False, 'error': 'Unknown action'}), 400
    db.session.commit()
    mqtt_link.reload_users()
    log_event('warning', 'auth', f"Logger '{lg.name}': {what}", gateway_id=lg.gateway_id, username=current_user.username)
    return jsonify(dict(out, gateway_id=lg.gateway_id, name=lg.name, host=_mqtt_address(), port=443, path='/mqtt'))


# ---------------------------------------------------------------- remote access (Cloudflare Tunnel)
tunnel = cloudflare_tunnel.TunnelProcess(lambda level, msg: log_event(level, 'system', msg))
_ra_lock = threading.Lock()
_ra_job = {'id': 0, 'kind': None, 'running': False, 'steps': [], 'ok': None, 'error': None, 'result': {}}


def _ra_cfg():
    cfg = config_store.load()
    ra = cfg['remote_access']
    if not ra.get('install_id'):
        ra['install_id'] = secrets.token_hex(4)
        config_store.update('remote_access', {'install_id': ra['install_id']})
    return ra


def _ra_save(**values):
    return config_store.update('remote_access', values)['remote_access']


def _ra_default_service():
    return f"http://localhost:{int(config_store.load().get('web_port') or 8080)}"


def _ra_mask(secret):
    s = (secret or '').strip()
    return ('saved, ends in …' + s[-4:]) if len(s) > 8 else ('saved' if s else '')


def _ra_url(ra):
    h = (ra.get('hostname') or '').strip()
    return ('https://' + h) if h and ra.get('tunnel_token') else ''


class _RAJob:
    """Progress of one connect / remove run, shown in the page's popup."""
    def __init__(self, kind, names):
        with _ra_lock:
            _ra_job.update(id=_ra_job['id'] + 1, kind=kind, running=True, ok=None, error=None, result={},
                           steps=[{'name': n, 'status': 'pending', 'detail': ''} for n in names])
        self.i = -1

    def next(self, detail=''):
        with _ra_lock:
            steps = _ra_job['steps']
            if 0 <= self.i < len(steps) and steps[self.i]['status'] == 'running':
                steps[self.i]['status'] = 'ok'
            self.i += 1
            if self.i < len(steps):
                steps[self.i].update(status='running', detail=detail)

    def detail(self, text, status=None):
        with _ra_lock:
            st = _ra_job['steps'][self.i]
            st['detail'] = text
            if status:
                st['status'] = status

    def finish(self, ok, error=None, **result):
        with _ra_lock:
            for st in _ra_job['steps']:
                if st['status'] == 'running':
                    st['status'] = 'ok' if ok else 'error'
                    if not ok and error:
                        st['detail'] = error
                elif st['status'] == 'pending' and not ok:
                    st['status'] = 'skipped'
            _ra_job.update(running=False, ok=ok, error=error, result=result)


def _ra_start_tunnel(job, token):
    job.next()
    ver = cloudflare_tunnel.cloudflared_version()
    if not ver:
        raise cloudflare_tunnel.CloudflareError('cloudflared is not in this container. Rebuild the image '
                                                '(docker compose build rc) and start it again.')
    job.detail(f'cloudflared {ver}')
    job.next()
    tunnel.start(token)
    job.detail('Running inside Flxin RC; it starts again with the container')


def _ra_run_connect(form, username):
    api_mode = form['mode'] == 'api'
    names = (['Check API token and domain', 'Create or reuse the tunnel', 'Point the tunnel at Flxin RC',
              'Create the DNS record', 'Publish the database for loggers', 'Publish MQTT for loggers', 'Set up the login (Cloudflare Access)',
              'Check cloudflared',
              'Start the tunnel', 'Wait for the tunnel to connect'] if api_mode else
             ['Check the tunnel token', 'Check cloudflared', 'Start the tunnel', 'Wait for the tunnel to connect'])
    job = _RAJob('connect', names)
    try:
        if api_mode:
            _ra_connect_api(job, form)
        else:
            _ra_connect_token(job, form)
        ra = _ra_save(enabled=True, connected_at=datetime.now().strftime('%Y-%m-%d %H:%M:%S'), last_error='')
        job.finish(True, url=_ra_url(ra))
        log_event('info', 'system', f"Remote access connected: {_ra_url(ra)} ({ra['mode']} mode)", username=username)
    except Exception as e:
        msg = str(e) or e.__class__.__name__
        _ra_save(last_error=msg[:1000])
        log_event('error', 'system', f'Remote access connect failed: {msg}', username=username)
        job.finish(False, msg)


def _ra_connect_api(job, form):
    cm = cloudflare_tunnel
    api = cm.CloudflareAPI(form['api_token'])
    hostname = f"{form['subdomain']}.{form['domain']}"
    ra = _ra_cfg()

    job.next()
    zone = api.find_zone(form['domain'])
    account_id = (zone.get('account') or {}).get('id')
    if not account_id:
        raise cm.CloudflareError('Could not read the account of this domain from Cloudflare')
    old_hostname, old_zone = ra.get('hostname'), ra.get('zone_id')
    ra = _ra_save(mode='api', api_token=form['api_token'], account_id=account_id, zone_id=zone['id'],
                  domain=form['domain'], subdomain=form['subdomain'], local_service=form['local_service'])
    job.detail(f"Domain {zone['name']} found ({zone.get('status', '')})")

    job.next()
    name = f"flxin-rc-{ra['install_id']}"
    t = None
    if ra.get('tunnel_id') and ra.get('account_id') == account_id:
        try:
            t = api.get_tunnel(account_id, ra['tunnel_id'])
            if t.get('deleted_at'):
                t = None
        except cm.CloudflareError:
            t = None
    t = t or api.find_tunnel(account_id, name)
    if t:
        job.detail(f"Reusing tunnel {t['name']}")
    else:
        t = api.create_tunnel(account_id, name)
        job.detail(f"Created tunnel {t['name']}")
    ra = _ra_save(tunnel_id=t['id'], tunnel_name=t['name'], tunnel_token=api.tunnel_token(account_id, t['id']))

    job.next()
    db_host = f"{form['db_subdomain']}.{form['domain']}" if form['db_enabled'] else ''
    routes = [(hostname, ra['local_service'])]
    if db_host:
        routes.append((db_host, form['db_service']))
    mqtt_host = f"{form['mqtt_subdomain']}.{form['domain']}" if form['mqtt_enabled'] else ''
    mqtt_service = f"http://127.0.0.1:{int(config_store.load()['mqtt'].get('ws_port') or 9001)}"
    if mqtt_host:
        routes.append((mqtt_host, mqtt_service))
    api.put_tunnel_config(account_id, ra['tunnel_id'], routes)
    job.detail('; '.join(f'{h} → {svc}' for h, svc in routes))

    job.next()
    target = f"{ra['tunnel_id']}.cfargotunnel.com"
    if old_hostname and old_hostname != hostname and old_zone:
        try:
            old = api.find_dns(old_zone, old_hostname)
            if old and old.get('content') == target:
                api.delete_dns(old_zone, old['id'])
        except cm.CloudflareError:
            pass
    rec = api.find_dns(zone['id'], hostname)
    if rec and rec.get('content') != target and not form['replace_dns']:
        raise cm.CloudflareError(f"{hostname} already exists in DNS ({rec.get('type')} → {rec.get('content')}). "
                                 'It may belong to a logger or another website. Choose another subdomain, or tick '
                                 '"Replace an existing DNS record".')
    rec = api.upsert_cname(zone['id'], hostname, target, rec['id'] if rec else None, comment='Flxin RC')
    ra = _ra_save(dns_record_id=rec['id'], hostname=hostname)
    job.detail(f'{hostname} CNAME {target} (proxied, HTTPS)')

    job.next()
    old_db = ra.get('db_hostname') if ra.get('db_enabled') else ''
    if old_db and old_db != db_host and ra.get('zone_id'):
        try:   # published before under another name (or turned off): remove our old record
            old = api.find_dns(ra['zone_id'], old_db)
            if old and old.get('content') == target:
                api.delete_dns(ra['zone_id'], old['id'])
        except cm.CloudflareError:
            pass
    if db_host:
        rec = api.find_dns(zone['id'], db_host)
        if rec and rec.get('content') != target and not form['replace_dns']:
            raise cm.CloudflareError(f"{db_host} already exists in DNS ({rec.get('type')} → {rec.get('content')}). "
                                     'Choose another database subdomain, or tick "Replace an existing DNS record".')
        rec = api.upsert_cname(zone['id'], db_host, target, rec['id'] if rec else None, comment='Flxin RC database')
        ra = _ra_save(db_enabled=True, db_subdomain=form['db_subdomain'], db_hostname=db_host, db_dns_record_id=rec['id'])
        job.detail(f"{db_host} → {form['db_service']}. Loggers connect with cloudflared (Connect through Cloudflare Tunnel).")
    else:
        ra = _ra_save(db_enabled=False, db_hostname='', db_dns_record_id='')
        job.detail('Not published', 'skipped')

    job.next()
    ra = _ra_publish_mqtt(job, api, zone, ra, form, mqtt_host, target)

    job.next()
    if form['access_enabled']:
        label = f"Flxin RC {form['subdomain']}"
        app_id = ra.get('access_app_id')
        if not app_id:
            found = api.find_access_app(account_id, hostname)
            app_id = found['id'] if found else ''
        pol = api.upsert_access_policy(account_id, label + ' - allowed', form['access_rules'], ra.get('access_policy_id'))
        app_ = api.upsert_access_app(account_id, label, hostname, pol['id'], app_id or None)
        ra = _ra_save(access_enabled=True, access_emails=form['access_emails'],
                      access_policy_id=pol['id'], access_app_id=app_['id'])
        job.detail(f"Login required; {len(form['access_rules'])} allowed email rule(s)")
    else:
        _ra_remove_access(api, ra)
        ra = _ra_save(access_enabled=False)
        job.detail('Skipped: anyone with the address reaches the Flxin RC login page', 'skipped')

    _ra_start_tunnel(job, ra['tunnel_token'])

    job.next()
    if not tunnel.wait_connected(60):
        raise cm.CloudflareError('The tunnel did not connect within 60 seconds. Open "Tunnel log" on the page to see why.')
    st = api.get_tunnel(account_id, ra['tunnel_id'])
    job.detail(f"Tunnel {st.get('status', 'connected')}, {len(st.get('connections') or []) or tunnel.connections} connection(s)")


def _ra_publish_mqtt(job, api, zone, ra, form, host, target):
    cm = cloudflare_tunnel
    old_host = ra.get('mqtt_hostname') if ra.get('mqtt_enabled') else ''
    if old_host and old_host != host and ra.get('zone_id'):
        try:
            old = api.find_dns(ra['zone_id'], old_host)
            if old and old.get('content') == target:
                api.delete_dns(ra['zone_id'], old['id'])
        except cm.CloudflareError:
            pass
    if not host:
        job.detail('Not published', 'skipped')
        return _ra_save(mqtt_enabled=False, mqtt_hostname='', mqtt_dns_record_id='')
    rec = api.find_dns(zone['id'], host)
    if rec and rec.get('content') != target and not form['replace_dns']:
        raise cm.CloudflareError(f"{host} already exists in DNS ({rec.get('type')} → {rec.get('content')}). "
                                 'Choose another MQTT subdomain, or tick "Replace an existing DNS record".')
    rec = api.upsert_cname(zone['id'], host, target, rec['id'] if rec else None, comment='Flxin RC MQTT')
    ra = _ra_save(mqtt_enabled=True, mqtt_subdomain=form['mqtt_subdomain'], mqtt_hostname=host, mqtt_dns_record_id=rec['id'])
    text = f'Loggers connect to {host}, port 443.'
    try:      # loggers cannot pass a Cloudflare login page
        blocker = api.find_access_app(ra['account_id'], host) or api.find_access_app(ra['account_id'], '*.' + form['domain'])
        if blocker:
            text += (f" WARNING: the Cloudflare Access application '{blocker.get('name')}' also covers this address and "
                     'will block the loggers. Exclude it in Zero Trust → Access controls → Applications.')
    except cm.CloudflareError:
        pass
    job.detail(text)
    return ra


def _ra_remove_access(api, ra):
    for key, fn in (('access_app_id', api.delete_access_app), ('access_policy_id', api.delete_access_policy)):
        if ra.get(key):
            try:
                fn(ra['account_id'], ra[key])
            except cloudflare_tunnel.CloudflareError:
                pass
            _ra_save(**{key: ''})


def _ra_connect_token(job, form):
    job.next()
    info = form['token_info']
    _ra_save(mqtt_enabled=bool(form['mqtt_host']), mqtt_hostname=form['mqtt_host'], mqtt_dns_record_id='')
    _ra_save(mode='token', tunnel_token=form['tunnel_token'], tunnel_id=info['t'], account_id=info['a'],
             tunnel_name='', hostname=form['public_url'], local_service=form['local_service'])
    job.detail(f"Tunnel {info['t']}")
    _ra_start_tunnel(job, form['tunnel_token'])
    job.next()
    if not tunnel.wait_connected(60):
        raise cloudflare_tunnel.CloudflareError('The tunnel did not connect within 60 seconds. Check the token and '
                                                'open "Tunnel log" on the page.')
    job.detail(f'{tunnel.connections} connection(s) to Cloudflare')


def _ra_run_remove(username):
    job = _RAJob('remove', ['Stop the tunnel', 'Remove the login (Cloudflare Access)', 'Remove the DNS record',
                            'Delete the tunnel'])
    ra = _ra_cfg()
    try:
        job.next()
        tunnel.stop()
        job.detail('Stopped')
        if ra['mode'] == 'api' and ra.get('api_token') and ra.get('account_id'):
            api = cloudflare_tunnel.CloudflareAPI(ra['api_token'])
            job.next()
            _ra_remove_access(api, ra)
            job.next()
            removed = []
            for h in (ra.get('hostname'), ra.get('db_hostname'), ra.get('mqtt_hostname')):
                r_ = api.find_dns(ra['zone_id'], h) if ra.get('zone_id') and h else None
                if r_ and r_.get('content') == f"{ra['tunnel_id']}.cfargotunnel.com":
                    api.delete_dns(ra['zone_id'], r_['id'])
                    removed.append(h)
            if removed:
                job.detail(', '.join(removed) + ' removed')
            else:
                job.detail('No record of ours to remove', 'skipped')
            job.next()
            if ra.get('tunnel_id'):
                time.sleep(3)
                try:
                    api.delete_tunnel(ra['account_id'], ra['tunnel_id'])
                    job.detail(f"Tunnel {ra.get('tunnel_name') or ra['tunnel_id']} deleted")
                except cloudflare_tunnel.CloudflareError as e:
                    if 'not found' not in str(e).lower():
                        raise
                    job.detail('Tunnel was already deleted', 'skipped')
        else:
            job.next(); job.detail('Not used in tunnel token mode', 'skipped')
            job.next(); job.detail('Managed in the Cloudflare dashboard', 'skipped')
            job.next(); job.detail('Delete the tunnel in Cloudflare: Networking → Tunnels', 'skipped')
        _ra_save(enabled=False, tunnel_id='', tunnel_token='', tunnel_name='', dns_record_id='',
                 db_enabled=False, db_hostname='', db_dns_record_id='',
                 mqtt_enabled=False, mqtt_hostname='', mqtt_dns_record_id='', connected_at='', last_error='')
        job.finish(True)
        log_event('info', 'system', f"Remote access removed ({ra.get('hostname') or ''})", username=username)
    except Exception as e:
        log_event('error', 'system', f'Remote access remove failed: {e}', username=username)
        job.finish(False, str(e))


@app.route('/settings/remote-access')
@login_required
@role_required('admin')
def remote_access():
    ra = _ra_cfg()
    return render_template('remote_access.html', mqtt_ws_port=config_store.load()['mqtt'].get('ws_port') or 9001, ra=ra, public_url=_ra_url(ra),
                           api_token_mask=_ra_mask(ra.get('api_token')),
                           tunnel_token_mask=_ra_mask(ra.get('tunnel_token') if ra.get('mode') == 'token' else ''),
                           tunnel_name=f"flxin-rc-{ra['install_id']}",
                           default_service=_ra_default_service(),
                           rc_opc_port=config_store.load()['opc'].get('port', 4840),
                           builtin_available=config_store.builtin_available(),
                           builtin_default_pw=config_store.load()['db']['builtin'].get('password') == config_store.DEFAULT_BUILTIN_PASSWORD)


@app.route('/api/remote-access/connect', methods=['POST'])
@login_required
@role_required('admin')
def remote_access_connect():
    if _ra_job['running']:
        return jsonify({'success': False, 'error': 'A remote access job is already running'}), 409
    p = request.get_json(silent=True) or {}
    cm = cloudflare_tunnel
    ra = _ra_cfg()
    form = {'mode': 'token' if p.get('mode') == 'token' else 'api'}
    try:
        form['local_service'] = cm.clean_local_service(p.get('local_service') or _ra_default_service())
        if form['mode'] == 'api':
            form['api_token'] = (p.get('api_token') or '').strip() or ra.get('api_token') or ''
            if not form['api_token']:
                raise ValueError('Enter the Cloudflare API token')
            form['domain'] = cm.clean_domain(p.get('domain'))
            form['subdomain'] = cm.clean_subdomain(p.get('subdomain'))
            form['replace_dns'] = bool(p.get('replace_dns'))
            form['access_enabled'] = bool(p.get('access_enabled'))
            form['access_emails'] = (p.get('access_emails') or '').strip()
            if form['access_enabled']:
                form['access_rules'] = cm.parse_access_rules(form['access_emails'])
            form['db_enabled'] = bool(p.get('db_enabled'))
            if form['db_enabled']:
                b = config_store.load()['db']['builtin']
                if not config_store.builtin_available():
                    raise ValueError('There is no built-in database in this installation to publish')
                if (b.get('password') or '') == config_store.DEFAULT_BUILTIN_PASSWORD:
                    raise ValueError('The built-in database still has the default password flxinrc. Change it on the '
                                     'Database page before publishing the database to the internet.')
                form['db_subdomain'] = cm.clean_subdomain(p.get('db_subdomain') or 'db')
                if form['db_subdomain'] == form['subdomain']:
                    raise ValueError('The database needs a different subdomain from the web page')
                form['db_service'] = f"tcp://{b['host']}:{int(b.get('port') or 5432)}"
            form['mqtt_enabled'] = bool(p.get('mqtt_enabled'))
            if form['mqtt_enabled']:
                form['mqtt_subdomain'] = cm.clean_subdomain(p.get('mqtt_subdomain') or 'mqtt')
                if form['mqtt_subdomain'] in (form['subdomain'], form.get('db_subdomain')):
                    raise ValueError('MQTT needs a subdomain of its own, different from the web page and the database')
        else:
            raw = (p.get('tunnel_token') or '').strip()
            if not raw and ra.get('mode') == 'token':
                raw = ra.get('tunnel_token') or ''
            form['tunnel_token'], form['token_info'] = cm.decode_tunnel_token(raw)
            form['public_url'] = re.sub(r'^https?://', '', (p.get('public_url') or '').strip()).strip('/')
            form['mqtt_host'] = re.sub(r'^(https?|wss?)://', '', (p.get('mqtt_host') or '').strip().lower()).split('/')[0]
            if form['mqtt_host'] and not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', form['mqtt_host']):
                raise ValueError('The MQTT address must look like mqtt.yourdomain.com')
    except ValueError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    threading.Thread(target=_ra_run_connect, args=(form, current_user.username), daemon=True).start()
    time.sleep(0.05)
    return jsonify({'success': True, 'job': _ra_job['id']})


@app.route('/api/remote-access/remove', methods=['POST'])
@login_required
@role_required('admin')
def remote_access_remove():
    if _ra_job['running']:
        return jsonify({'success': False, 'error': 'A remote access job is already running'}), 409
    threading.Thread(target=_ra_run_remove, args=(current_user.username,), daemon=True).start()
    time.sleep(0.05)
    return jsonify({'success': True, 'job': _ra_job['id']})


@app.route('/api/remote-access/job')
@login_required
@role_required('admin')
def remote_access_job():
    with _ra_lock:
        return jsonify(json.loads(json.dumps(_ra_job)))


@app.route('/api/remote-access/status')
@login_required
@role_required('admin')
def remote_access_status():
    ra = _ra_cfg()
    out = {'mode': ra['mode'], 'url': _ra_url(ra), 'configured': bool(ra.get('tunnel_token')),
           'enabled': bool(ra.get('enabled')), 'process': tunnel.status(),
           'cloudflared': cloudflare_tunnel.cloudflared_version(),
           'tunnel_name': ra.get('tunnel_name') or ra.get('tunnel_id') or '',
           'access_enabled': bool(ra.get('access_enabled') and ra.get('access_app_id')),
           'db_hostname': ra.get('db_hostname') if ra.get('db_enabled') and ra.get('tunnel_token') else '',
           'mqtt_hostname': ra.get('mqtt_hostname') if ra.get('mqtt_enabled') and ra.get('tunnel_token') else '',
           'connected_at': ra.get('connected_at') or '', 'last_error': ra.get('last_error') or '',
           'tunnel_status': None, 'connections': []}
    if ra['mode'] == 'api' and ra.get('api_token') and ra.get('account_id') and ra.get('tunnel_id'):
        try:
            t = cloudflare_tunnel.CloudflareAPI(ra['api_token'], timeout=8).get_tunnel(ra['account_id'], ra['tunnel_id'])
            out['tunnel_status'] = t.get('status')
            out['connections'] = [{'colo': c.get('colo_name')} for c in (t.get('connections') or [])]
        except Exception as e:
            out['tunnel_status'] = 'unknown'
            out['cloud_error'] = str(e)
    return jsonify(out)


@app.route('/api/remote-access/service', methods=['POST'])
@login_required
@role_required('admin')
def remote_access_service():
    action = (request.get_json(silent=True) or {}).get('action')
    ra = _ra_cfg()
    try:
        if action == 'stop':
            tunnel.stop()
            _ra_save(enabled=False)
        elif action in ('start', 'restart'):
            if not ra.get('tunnel_token'):
                raise cloudflare_tunnel.CloudflareError('Remote access is not set up. Click Connect first.')
            tunnel.start(ra['tunnel_token'])
            _ra_save(enabled=True)
        else:
            return jsonify({'success': False, 'error': 'Unknown action'}), 400
        log_event('info', 'system', f'Remote access tunnel {action}', username=current_user.username)
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    return jsonify({'success': True, 'process': tunnel.status()})


@app.route('/api/remote-access/log')
@login_required
@role_required('admin')
def remote_access_log():
    return jsonify({'log': tunnel.log(150)})


@app.route('/settings/opc', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def opc_settings():
    cfg = config_store.load()
    if request.method == 'POST':
        f = request.form
        try:
            port = int(f.get('port') or 4840)
        except ValueError:
            port = 0
        if not (1 <= port <= 65535):
            flash('OPC port must be 1-65535', 'danger')
            return redirect(url_for('opc_settings'))
        username = (f.get('username') or '').strip()
        password = f.get('password') if f.get('password') else cfg['opc'].get('password', '')
        if f.get('clear_credentials') == 'on':
            username, password = '', ''
        if username and not password:
            flash('Set a password for the OPC user', 'danger')
            return redirect(url_for('opc_settings'))
        cfg['opc'].update({'enabled': f.get('enabled') == 'on', 'host': (f.get('host') or '0.0.0.0').strip(),
                           'port': port, 'path': (f.get('path') or 'flxinrc').strip().strip('/') or 'flxinrc',
                           'server_name': (f.get('server_name') or 'Flxin RC OPC UA Server').strip(),
                           'username': username, 'password': password,
                           'allow_writes': f.get('allow_writes') == 'on'})
        config_store.save(cfg)
        log_event('info', 'opc', f"OPC UA settings changed (enabled={cfg['opc']['enabled']}, port={port}, "
                                 f"login={'yes' if username else 'no'}, writes={cfg['opc']['allow_writes']})",
                  username=current_user.username)
        threading.Thread(target=opc.start, args=(cfg['opc'],), daemon=True).start()
        flash('OPC UA settings saved; the server is restarting', 'success')
        return redirect(url_for('opc_settings'))
    sample = next(iter(monitor.state['points'].values()), None)
    return render_template('opc.html', cfg=cfg, sample=sample)


@app.route('/api/opc/points')
@login_required
@role_required('admin')
def api_opc_points():
    rows = opc.address_rows(monitor.state['points'])
    return jsonify({'points': rows, 'running': opc.status['running'], 'endpoint': opc.status['endpoint'],
                    'refreshed_at': monitor.state['refreshed_at']})


@app.route('/settings/opc/points.csv')
@login_required
@role_required('admin')
def opc_points_csv():
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['Logger', 'Gateway ID', 'Device', 'Point', 'Point ID', 'Data type', 'OPC type', 'Access',
                'Value NodeId', 'Timestamp NodeId', 'Setpoint NodeId', 'WriteStatus NodeId', 'Browse path'])
    for r in opc.address_rows(monitor.state['points']):
        w.writerow([r['logger_name'], r['gateway_id'], r['device_name'], r['point_name'], r['point_id'], r['data_type'],
                    r['opc_type'], 'Read/Write' if r['writable'] else 'Read', r['value_node'], r['timestamp_node'],
                    r['setpoint_node'] or '', r['write_status_node'] or '', r['browse_path']])
    return app.response_class('\ufeff' + buf.getvalue(), mimetype='text/csv',
                              headers={'Content-Disposition': 'attachment; filename=flxin_rc_opc_points.csv'})


# ---------------------------------------------------------------- Modbus TCP server
@app.route('/settings/modbus', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def modbus_settings():
    cfg = config_store.load()
    if request.method == 'POST':
        f = request.form
        try:
            port = int(f.get('port') or 502)
        except ValueError:
            port = 0
        if not (1 <= port <= 65535):
            flash('Modbus port must be 1-65535', 'danger')
            return redirect(url_for('modbus_settings'))
        cfg['modbus'].update({'enabled': f.get('enabled') == 'on', 'host': (f.get('host') or '0.0.0.0').strip(),
                              'port': port, 'word_order': 'CDAB' if f.get('word_order') == 'CDAB' else 'ABCD',
                              'allow_writes': f.get('allow_writes') == 'on'})
        config_store.save(cfg)
        log_event('info', 'modbus', f"Modbus settings changed (enabled={cfg['modbus']['enabled']}, port={port}, "
                                    f"word order={cfg['modbus']['word_order']}, writes={cfg['modbus']['allow_writes']})",
                  username=current_user.username)
        threading.Thread(target=modbus.start, args=(cfg['modbus'],), daemon=True).start()
        flash('Modbus settings saved; the server is restarting', 'success')
        return redirect(url_for('modbus_settings'))
    return render_template('modbus.html', cfg=cfg)


@app.route('/api/modbus/points')
@login_required
@role_required('admin')
def api_modbus_points():
    rows = modbus.address_rows(monitor.state['points'])
    return jsonify({'points': rows, 'running': modbus.status['running'], 'endpoint': modbus.status['endpoint'],
                    'status': modbus.status, 'refreshed_at': monitor.state['refreshed_at']})


@app.route('/settings/modbus/release', methods=['POST'])
@login_required
@role_required('admin')
def modbus_release():
    st = monitor.state
    if not st['db']['connected'] or (_mqtt_mode() and any(not l['points'] for l in st['loggers'].values())):
        flash('Not now: the point list is incomplete (connection down, or a logger that has not sent its points yet). '
              'Releasing now could give away addresses that are still in use.', 'danger')
        return redirect(url_for('modbus_settings'))
    n = modbus.release_unused()
    log_event('info', 'modbus', f'Modbus: released {n} address(es) of deleted points', username=current_user.username)
    flash(f'Released {n} address(es) of points that no longer exist' if n else 'No unused addresses', 'success')
    return redirect(url_for('modbus_settings'))


@app.route('/settings/modbus/points.csv')
@login_required
@role_required('admin')
def modbus_points_csv():
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    wo = config_store.load()['modbus'].get('word_order', 'ABCD')
    w.writerow(['Logger', 'Gateway ID', 'Device', 'Point', 'Point ID', 'Data type', 'Access',
                'Holding register (0-based)', 'Holding register (4xxxx)', 'Input register (3xxxx)', 'Format',
                'Coil (0-based)', 'Coil (0xxxx)', 'Discrete input (1xxxx)'])
    for r in modbus.address_rows(monitor.state['points']):
        if not r['in_use']:
            continue
        w.writerow([r['logger_name'], r['gateway_id'], r['device_name'], r['point_name'], r['point_id'], r['data_type'],
                    'Read/Write' if r['writable'] else 'Read', r['hr'], r['hr_1'], r['ir_1'], f'float32 {wo}',
                    '' if r['coil'] is None else r['coil'], r['coil_1'] or '', r['di_1'] or ''])
    return app.response_class('\ufeff' + buf.getvalue(), mimetype='text/csv',
                              headers={'Content-Disposition': 'attachment; filename=flxin_rc_modbus_points.csv'})


# ---------------------------------------------------------------- Network (adapters of the Linux PC)
def _find_iface(name):
    for i in net_config.list_interfaces():
        if i['name'] == name:
            return i
    return None


@app.route('/settings/network')
@login_required
@role_required('admin')
def network_settings():
    ok, why = net_config.supported()
    return render_template('network.html', net_supported=ok, net_reason=why,
                           backend=net_config.backend() if ok else None,
                           hostname=net_config.hostname(), confirm_seconds=net_changer.confirm_seconds)


@app.route('/api/network/interfaces')
@login_required
@role_required('admin')
def api_network_interfaces():
    ok, why = net_config.supported()
    if not ok:
        return jsonify({'supported': False, 'reason': why, 'interfaces': [], 'pending': None})
    try:
        ifaces = net_config.list_interfaces()
    except net_config.NetError as e:
        return jsonify({'supported': True, 'error': str(e), 'interfaces': [], 'pending': net_changer.status()})
    browser_host = request.host.rsplit(':', 1)[0].strip('[]')
    for i in ifaces:
        i['current'] = net_config.current_settings(i)
        i['netmask'] = net_config.mask_from(i['current']['prefix'] or 24)
        i['browser_here'] = any(a['address'] == browser_host for a in i['addresses'])
    return jsonify({'supported': True, 'backend': net_config.backend(), 'interfaces': ifaces,
                    'pending': net_changer.status()})


@app.route('/api/network/apply', methods=['POST'])
@login_required
@role_required('admin')
def api_network_apply():
    ok, why = net_config.supported()
    if not ok:
        return jsonify({'success': False, 'error': why}), 400
    data = request.get_json(silent=True) or {}
    try:
        iface = _find_iface(str(data.get('name') or ''))
        if iface is None:
            return jsonify({'success': False, 'error': 'Adapter not found'}), 404
        if not iface['configurable']:
            return jsonify({'success': False, 'error': iface['why_not']}), 400
        new = net_config.validate(data)
        # the same address on two adapters breaks routing
        if new['mode'] == 'static':
            for other in net_config.list_interfaces():
                if other['name'] != iface['name'] and any(a['address'] == new['address'] for a in other['addresses']):
                    return jsonify({'success': False, 'error': f"{new['address']} is already used by {other['name']}"}), 400
        net_changer.change(iface, new, username=current_user.username)
    except net_config.NetError as e:
        return jsonify({'success': False, 'error': str(e)}), 400
    port = request.host.rsplit(':', 1)[1] if ':' in request.host.split(']')[-1] else ''
    browser_host = request.host.rsplit(':', 1)[0].strip('[]') if port else request.host
    here = any(a['address'] == browser_host for a in iface['addresses'])
    new_url = None
    if here and new['mode'] == 'static' and new['address'] != browser_host:
        new_url = f"http://{new['address']}{':' + port if port else ''}{url_for('network_settings')}"
    return jsonify({'success': True, 'browser_here': here, 'new_url': new_url,
                    'message': f"Applying {net_config.describe(new)} to {iface['name']}"})


@app.route('/api/network/keep', methods=['POST'])
@login_required
@role_required('admin')
def api_network_keep():
    try:
        net_changer.keep(username=current_user.username)
        return jsonify({'success': True})
    except net_config.NetError as e:
        return jsonify({'success': False, 'error': str(e)}), 409


@app.route('/api/network/undo', methods=['POST'])
@login_required
@role_required('admin')
def api_network_undo():
    try:
        net_changer.undo(username=current_user.username)
        return jsonify({'success': True})
    except net_config.NetError as e:
        return jsonify({'success': False, 'error': str(e)}), 409


# ---------------------------------------------------------------- startup
def init_local_db():
    with app.app_context():
        db.create_all()
        if User.query.count() == 0:
            u = User(username='admin', role='admin', must_change_password=True)
            u.set_password('admin')
            db.session.add(u)
            db.session.commit()
            log.warning("Created default user admin / admin - change it after the first login")


def start_services():
    init_local_db()
    cfg = config_store.load()
    if not os.path.exists(config_store.CONFIG_PATH):
        config_store.save(cfg)
    log_event('info', 'system', f'{APP_FULL_NAME} {APP_VERSION} started')
    if cfg.get('data_source') == 'mqtt':
        try:
            mqtt_link.start(config_store.mqtt_settings())
        except Exception as e:
            log_event('error', 'mqtt', f'The MQTT link could not start: {e}')
    monitor.tick()                 # first snapshot before the OPC server builds its nodes
    monitor.start()
    opc.start(cfg['opc'])
    modbus.start(cfg['modbus'])
    ra = cfg.get('remote_access') or {}
    if ra.get('enabled') and ra.get('tunnel_token'):
        try:
            tunnel.start(ra['tunnel_token'])
            log_event('info', 'system', f"Remote access tunnel starting ({ra.get('hostname') or ra.get('tunnel_id')})")
        except Exception as e:
            log_event('error', 'system', f'Remote access tunnel could not start: {e}')


if __name__ == '__main__':
    start_services()
    port = int(config_store.load().get('web_port') or 8080)
    try:
        from waitress import serve
        log.info(f'Web GUI on http://0.0.0.0:{port}')
        serve(app, host='0.0.0.0', port=port, threads=8)
    except ImportError:
        app.run(host='0.0.0.0', port=port, threaded=True, use_reloader=False)
