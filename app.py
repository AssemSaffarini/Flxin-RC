"""Flxin RC (Flxin Remote Connect)

Web GUI + OPC UA server on top of the PostgreSQL database that Flxin DL101 loggers sync with.
Run:  python app.py      (web GUI on http://<pc>:8080, OPC UA on opc.tcp://<pc>:4840/flxinrc)
"""
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_wtf.csrf import CSRFError, CSRFProtect

import config_store
from local_models import EventLog, User, db
from monitor import Monitor, WriteRejected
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
opc = RCOpcServer(monitor, log_event)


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
            'rc_state': monitor.state, 'opc_status': opc.status}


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
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', gid) or '.' in gid:
        flash('Gateway ID: up to 64 letters, digits, _ or - (copy it from the logger: SQL Integration > Cloud Sync)', 'danger')
        return redirect(url_for('dashboard'))
    try:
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
        remote.delete_gateway(gateway_id, purge_data=purge)
        log_event('warning', 'logger', f"Logger {gateway_id} unregistered{' and its data deleted' if purge else ''}",
                  gateway_id=gateway_id, username=current_user.username)
        flash('Logger removed. It can no longer sync with this database.', 'success')
        monitor.refresh_now()
    except Exception as e:
        flash(f'Database error: {str(e).splitlines()[0]}', 'danger')
    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------- JSON API (GUI live updates + writes)
@app.route('/api/state')
@login_required
def api_state():
    st = monitor.state
    return jsonify({'db': st['db'], 'refreshed_at': st['refreshed_at'], 'opc': opc.status,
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
        code = {'unknown': 404, 'invalid': 400, 'offline': 409, 'database': 503}.get(e.kind, 403)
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
    return render_template('database.html', cfg=cfg, masked=config_store.masked_url(cfg['db']))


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
    monitor.tick()                 # first snapshot before the OPC server builds its nodes
    monitor.start()
    opc.start(cfg['opc'])


if __name__ == '__main__':
    start_services()
    port = int(config_store.load().get('web_port') or 8080)
    try:
        from waitress import serve
        log.info(f'Web GUI on http://0.0.0.0:{port}')
        serve(app, host='0.0.0.0', port=port, threads=8)
    except ImportError:
        app.run(host='0.0.0.0', port=port, threaded=True, use_reloader=False)
