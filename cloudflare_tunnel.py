"""Remote access to Flxin RC through a Cloudflare Tunnel.

Flxin RC runs in Docker, so there is no systemd: the app itself runs `cloudflared` (bundled in the
image) as a child process, restarts it if it stops, and starts it again when the container starts.

Two ways to set it up:
  * api   - the RC uses a Cloudflare API token to create the tunnel, its route, the DNS record and
            (optionally) a Cloudflare Access login.
  * token - the tunnel is made in the Cloudflare dashboard and only its tunnel token is pasted here.

Only the standard library is used (urllib) so no new pip packages are needed.
"""
import base64
import collections
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

API = 'https://api.cloudflare.com/client/v4'

SUBDOMAIN_RE = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$')
DOMAIN_RE = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
DOMAIN_RULE_RE = re.compile(r'^@[^@\s]+\.[^@\s]+$')


class CloudflareError(Exception):
    pass


# --------------------------------------------------------------------------- API client
class CloudflareAPI:
    def __init__(self, token, timeout=20):
        self.token = (token or '').strip()
        self.timeout = timeout

    def request(self, method, path, body=None, params=None):
        url = API + path
        if params:
            url += '?' + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            'Authorization': f'Bearer {self.token}',
            'Content-Type': 'application/json',
            'User-Agent': 'flxin-rc',
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as e:
            try:
                payload = json.loads(e.read().decode() or '{}')
            except Exception:
                raise CloudflareError(f'Cloudflare returned HTTP {e.code}')
            raise CloudflareError(_api_errors(payload) or f'Cloudflare returned HTTP {e.code}')
        except urllib.error.URLError as e:
            raise CloudflareError(f'Cannot reach api.cloudflare.com: {e.reason}')
        except TimeoutError:
            raise CloudflareError('Timed out talking to api.cloudflare.com')
        if not payload.get('success', False):
            raise CloudflareError(_api_errors(payload) or 'Cloudflare request failed')
        return payload.get('result')

    # zones / accounts
    def find_zone(self, domain):
        zones = self.request('GET', '/zones', params={'name': domain}) or []
        if not zones:
            raise CloudflareError(f'Domain {domain} was not found in this Cloudflare account, '
                                  'or the API token is not allowed to see it (needs a Zone policy for it with DNS: Edit and Zone: Read).')
        return zones[0]

    # tunnels
    def find_tunnel(self, account_id, name):
        res = self.request('GET', f'/accounts/{account_id}/cfd_tunnel',
                           params={'name': name, 'is_deleted': 'false'}) or []
        return res[0] if res else None

    def get_tunnel(self, account_id, tunnel_id):
        return self.request('GET', f'/accounts/{account_id}/cfd_tunnel/{tunnel_id}')

    def create_tunnel(self, account_id, name):
        return self.request('POST', f'/accounts/{account_id}/cfd_tunnel',
                            {'name': name, 'config_src': 'cloudflare',
                             'tunnel_secret': base64.b64encode(os.urandom(32)).decode()})

    def tunnel_token(self, account_id, tunnel_id):
        return self.request('GET', f'/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token')

    def put_tunnel_config(self, account_id, tunnel_id, routes):
        """routes: [(hostname, service), ...] e.g. ('rc.example.com', 'http://localhost:8080'),
        ('db.example.com', 'tcp://postgres:5432'). A 404 catch-all is added at the end."""
        ingress = [{'hostname': h, 'service': svc, 'originRequest': {}} for h, svc in routes]
        return self.request('PUT', f'/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations', {
            'config': {'ingress': ingress + [{'service': 'http_status:404'}]}})

    def delete_tunnel(self, account_id, tunnel_id):
        try:
            self.request('DELETE', f'/accounts/{account_id}/cfd_tunnel/{tunnel_id}/connections')
        except CloudflareError:
            pass
        return self.request('DELETE', f'/accounts/{account_id}/cfd_tunnel/{tunnel_id}')

    # DNS
    def find_dns(self, zone_id, hostname):
        res = self.request('GET', f'/zones/{zone_id}/dns_records', params={'name': hostname}) or []
        return res[0] if res else None

    def upsert_cname(self, zone_id, hostname, target, record_id=None, comment=''):
        body = {'type': 'CNAME', 'name': hostname, 'content': target, 'proxied': True, 'ttl': 1,
                'comment': comment[:100]}
        if record_id:
            return self.request('PUT', f'/zones/{zone_id}/dns_records/{record_id}', body)
        return self.request('POST', f'/zones/{zone_id}/dns_records', body)

    def delete_dns(self, zone_id, record_id):
        return self.request('DELETE', f'/zones/{zone_id}/dns_records/{record_id}')

    # Access (login in front of the site)
    def upsert_access_policy(self, account_id, name, include, policy_id=None):
        body = {'name': name, 'decision': 'allow', 'include': include}
        if policy_id:
            try:
                return self.request('PUT', f'/accounts/{account_id}/access/policies/{policy_id}', body)
            except CloudflareError:
                pass
        return self.request('POST', f'/accounts/{account_id}/access/policies', body)

    def find_access_app(self, account_id, hostname):
        for app in self.request('GET', f'/accounts/{account_id}/access/apps') or []:
            if (app.get('domain') or '').rstrip('/') == hostname:
                return app
        return None

    def upsert_access_app(self, account_id, name, hostname, policy_id, app_id=None):
        body = {'name': name, 'domain': hostname, 'type': 'self_hosted', 'session_duration': '24h',
                'app_launcher_visible': False, 'policies': [{'id': policy_id, 'precedence': 1}]}
        if app_id:
            try:
                return self.request('PUT', f'/accounts/{account_id}/access/apps/{app_id}', body)
            except CloudflareError:
                pass
        return self.request('POST', f'/accounts/{account_id}/access/apps', body)

    def delete_access_app(self, account_id, app_id):
        return self.request('DELETE', f'/accounts/{account_id}/access/apps/{app_id}')

    def delete_access_policy(self, account_id, policy_id):
        return self.request('DELETE', f'/accounts/{account_id}/access/policies/{policy_id}')


def _api_errors(payload):
    errs = payload.get('errors') or []
    msgs = []
    for e in errs:
        m = e.get('message') or ''
        if e.get('code') in (10000, 9109, 6003):
            m += ' (check the API token and its permissions)'
        msgs.append(m)
    return '; '.join(m for m in msgs if m)


# --------------------------------------------------------------------------- validation
def clean_subdomain(value):
    v = (value or '').strip().lower().rstrip('.')
    if not SUBDOMAIN_RE.match(v):
        raise ValueError('Subdomain may only use letters, digits and hyphens (for example site1)')
    return v


def clean_domain(value):
    v = (value or '').strip().lower().rstrip('.')
    v = re.sub(r'^https?://', '', v).split('/')[0]
    if not DOMAIN_RE.match(v):
        raise ValueError('Enter your domain like example.com')
    return v


def clean_local_service(value):
    v = (value or '').strip() or 'http://localhost:80'
    if not re.match(r'^https?://[^\s/]+(:\d+)?/?$', v):
        raise ValueError('Local address must look like http://localhost:80')
    return v.rstrip('/')


def parse_access_rules(text):
    """'a@b.com, @company.com' -> Cloudflare include rules. Raises ValueError on bad entries."""
    rules, bad = [], []
    for item in re.split(r'[\s,;]+', text or ''):
        item = item.strip().lower()
        if not item:
            continue
        if DOMAIN_RULE_RE.match(item):
            rules.append({'email_domain': {'domain': item[1:]}})
        elif EMAIL_RE.match(item):
            rules.append({'email': {'email': item}})
        else:
            bad.append(item)
    if bad:
        raise ValueError('Not an email or @domain: ' + ', '.join(bad))
    if not rules:
        raise ValueError('Enter at least one email (or @company.com) allowed to log in')
    return rules


def decode_tunnel_token(token):
    """A tunnel token is base64 JSON {"a": account, "t": tunnel id, "s": secret}."""
    t = (token or '').strip()
    if re.search(r'\s', t):  # pasted the whole install command
        m = re.search(r'(eyJ[A-Za-z0-9+/=_-]{20,})', t)
        t = m.group(1) if m else t
    try:
        pad = '=' * (-len(t) % 4)
        data = json.loads(base64.urlsafe_b64decode(t + pad).decode())
        if data.get('t') and data.get('a') and data.get('s'):
            return t, data
    except Exception:
        pass
    raise ValueError('That is not a valid tunnel token. Copy it from Cloudflare: Networking → '
                     'Tunnels → your tunnel → the long eyJ… string in the install command.')


# --------------------------------------------------------------------------- cloudflared process
def cloudflared_path():
    return os.environ.get('RC_CLOUDFLARED') or shutil.which('cloudflared')


def cloudflared_version():
    path = cloudflared_path()
    if not path:
        return None
    try:
        out = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r'version\s+(\S+)', out)
        return m.group(1) if m else out.strip()[:40]
    except Exception:
        return None


class TunnelProcess:
    """Runs `cloudflared tunnel run` with the tunnel token and keeps it running.

    state: 'stopped' | 'starting' | 'connected' | 'reconnecting' | 'failed'
    The token is passed in the environment (TUNNEL_TOKEN), never on the command line.
    Every start() begins a new generation with its own thread; threads of older
    generations notice they are stale and end without touching the state."""

    def __init__(self, on_event=None):
        self.on_event = on_event or (lambda level, msg: None)
        self._lock = threading.RLock()
        self._proc = None
        self._token = None
        self._gen = 0
        self.lines = collections.deque(maxlen=300)
        self.state = 'stopped'
        self.connections = 0
        self.started_at = None
        self.last_exit = None

    # ---- public
    def start(self, token):
        if not cloudflared_path():
            raise CloudflareError('cloudflared is not installed in this container. Rebuild the Flxin RC image '
                                  '(docker compose build rc) so it includes cloudflared.')
        with self._lock:
            self._gen += 1
            gen = self._gen
            self._token = token
            self._kill()
            self.state, self.connections = 'starting', 0
        threading.Thread(target=self._run, args=(gen,), daemon=True, name=f'cloudflared-{gen}').start()

    def stop(self):
        with self._lock:
            self._gen += 1
            self._kill()
            self._proc = None
            self.state, self.connections = 'stopped', 0

    def restart(self):
        with self._lock:
            if not self._token:
                raise CloudflareError('Remote access is not set up')
            self.start(self._token)

    def running(self):
        p = self._proc
        return bool(p and p.poll() is None)

    def wait_connected(self, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            if self.connections > 0:
                return True
            time.sleep(0.5)
        return self.connections > 0

    def status(self):
        return {'state': self.state, 'connections': self.connections, 'pid': self._proc.pid if self.running() else None,
                'started_at': self.started_at, 'last_exit': self.last_exit}

    def log(self, n=120):
        return '\n'.join(list(self.lines)[-n:])

    # ---- internals
    def _kill(self):
        p = self._proc
        if p and p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=8)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

    def _run(self, gen):
        backoff = 5
        while True:
            with self._lock:
                if gen != self._gen:
                    return
                env = dict(os.environ, TUNNEL_TOKEN=self._token)
                self.state, self.connections = 'starting', 0
                self.started_at = time.strftime('%Y-%m-%d %H:%M:%S')
                try:
                    proc = subprocess.Popen([cloudflared_path(), '--no-autoupdate', 'tunnel', 'run'], env=env,
                                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                    self._proc = proc
                except Exception as e:
                    proc = None
                    self.state, self.last_exit = 'failed', str(e)
            if proc:
                for line in proc.stdout:
                    if gen != self._gen:
                        break
                    self._line(line.rstrip())
                code = proc.wait()
            with self._lock:
                if gen != self._gen:
                    return
                self.last_exit = f'exit code {code}' if proc else self.last_exit
                self.state, self.connections = 'failed', 0
            self.on_event('warning', f'cloudflared stopped ({self.last_exit}); starting it again in {backoff} s')
            time.sleep(backoff)
            backoff = min(backoff * 2, 120)

    def _line(self, line):
        if not line:
            return
        if self._token:
            line = line.replace(self._token, '***')
        self.lines.append(line)
        if 'Registered tunnel connection' in line:
            first = self.connections == 0
            self.connections += 1
            self.state = 'connected'
            if first:
                self.on_event('info', 'Remote access tunnel connected to Cloudflare')
        elif re.search(r'(Connection terminated|Unregistered tunnel connection|Lost connection)', line):
            self.connections = max(0, self.connections - 1)
            if self.connections == 0 and self.state == 'connected':
                self.state = 'reconnecting'
        elif 'Unauthorized' in line or 'Invalid tunnel secret' in line:
            self.on_event('error', 'cloudflared: ' + line[-200:])
