"""Network adapters of the Linux PC that runs Flxin RC (native install, see install.sh).

Reads the adapters with `ip -j` and /sys/class/net. Changes IPv4 settings with the tool the
PC already uses:
  NetworkManager (Ubuntu Desktop, most PCs with a desktop)  -> nmcli connection modify / up
  netplan + systemd-networkd (Ubuntu Server)                -> /etc/netplan/90-flxin-rc.yaml + netplan apply

Every change is applied with a safety timer: when it is not confirmed within CONFIRM_SECONDS
(from the new address, if it changed) the previous settings are put back, so a wrong address
cannot lock the user out of a PC that has no screen.
"""
import copy
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

import config_store

CONFIRM_SECONDS = 120
NETPLAN_DIR = '/etc/netplan'
NETPLAN_FILE = '90-flxin-rc.yaml'
SYS_NET = '/sys/class/net'
SKIP_PREFIXES = ('lo', 'docker', 'veth', 'br-', 'virbr', 'vnet', 'tun', 'tap', 'wg', 'tailscale', 'zt', 'cni',
                 'flannel', 'lxc', 'dummy', 'kube', 'cali', 'vxlan', 'sit', 'ip6tnl', 'gre', 'bond_slave')


class NetError(Exception):
    pass


# ---------------------------------------------------------------- system helpers (tests replace _run)
def _run(args, timeout=30):
    if getattr(os, 'geteuid', lambda: 0)() != 0 and args[0] in ('nmcli', 'netplan'):
        args = ['sudo', '-n'] + list(args)
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise NetError(f'{args[0]} is not installed')
    except subprocess.TimeoutExpired:
        raise NetError(f"{' '.join(args[:3])} timed out")
    return p.returncode, p.stdout, p.stderr


def _try(args, timeout=15):
    """Like _run, but a missing tool is just a failed read."""
    try:
        return _run(args, timeout)
    except NetError as e:
        return 127, '', str(e)


def _check(args, timeout=60):
    rc, out, err = _run(args, timeout)
    if rc != 0:
        msg = (err or out).strip().splitlines()
        raise NetError(f"{' '.join(a for a in args[:4] if a not in ('sudo', '-n'))} failed: {msg[-1] if msg else rc}")
    return out


def _read(path, default=''):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return default


def in_docker():
    return os.path.exists('/.dockerenv') or 'docker' in _read('/proc/1/cgroup')


def supported():
    """(ok, reason)"""
    if not sys.platform.startswith('linux'):
        return False, 'Network settings can only be changed when Flxin RC runs on Linux.'
    if in_docker():
        return False, ('Flxin RC is running inside Docker, which cannot change the PC\'s network adapters. '
                       'Install Flxin RC directly on the Linux PC (install.sh) to use this page.')
    return True, ''


_backend_cache = {}


def backend():
    """'networkmanager' | 'netplan' | None"""
    if 'b' in _backend_cache and time.time() - _backend_cache['t'] < 30:
        return _backend_cache['b']
    b = None
    try:
        rc, out, _ = _try(['nmcli', '-t', '-f', 'RUNNING', 'general'], 10)
        if rc == 0 and out.strip() == 'running':
            b = 'networkmanager'
    except Exception:
        pass
    if b is None and shutil.which('netplan') and os.path.isdir(NETPLAN_DIR):
        b = 'netplan'
    _backend_cache.update(b=b, t=time.time())
    return b


# ---------------------------------------------------------------- read
def _kind(name, info):
    """ethernet | wifi | mobile | virtual | other"""
    if os.path.isdir(os.path.join(SYS_NET, name, 'wireless')) or name.startswith('wl'):
        return 'wifi'
    if name.startswith(('wwan', 'wwp', 'usb', 'ppp')) or info.get('link_type') == 'none':
        return 'mobile'
    if info.get('link_type') == 'ether':
        # a real adapter has a device link in sysfs; bridges, bonds and VLANs do not
        if not os.path.isdir(SYS_NET) or os.path.exists(os.path.join(SYS_NET, name, 'device')):
            return 'ethernet'
        return 'virtual'
    return 'other'


def _nm_devices():
    """device -> {'connection': name, 'state': ..., 'type': ...}"""
    out = {}
    rc, txt, _ = _try(['nmcli', '-t', '-f', 'DEVICE,TYPE,STATE,CONNECTION', 'device'], 15)
    if rc != 0:
        return out
    for line in txt.splitlines():
        parts = re.split(r'(?<!\\):', line)
        if len(parts) >= 4:
            dev, typ, state, con = (p.replace('\\:', ':') for p in parts[:4])
            out[dev] = {'type': typ, 'state': state, 'connection': con if con and con != '--' else ''}
    return out


def _nm_ipv4(connection):
    rc, txt, _ = _try(['nmcli', '-t', '-f', 'ipv4.method,ipv4.dns,ipv4.ignore-auto-dns', 'connection', 'show', connection], 15)
    vals = {}
    if rc == 0:
        for line in txt.splitlines():
            k, _, v = line.partition(':')
            vals[k] = v
    return vals


def _dns_for(name, bk):
    if bk == 'networkmanager':
        rc, txt, _ = _try(['nmcli', '-g', 'IP4.DNS', 'device', 'show', name], 10)
        if rc == 0:
            return [d for d in re.split(r'[|\s]+', txt.strip()) if d]
    rc, txt, _ = _try(['resolvectl', 'dns', name], 10)
    if rc == 0 and ':' in txt:
        return [d for d in txt.split(':', 1)[1].split() if '.' in d]
    if rc == 127:                         # no systemd-resolved: the PC-wide DNS servers
        return [l.split()[1] for l in _read('/etc/resolv.conf').splitlines()
                if l.startswith('nameserver') and len(l.split()) > 1 and '.' in l.split()[1]
                and not l.split()[1].startswith('127.')]
    return []


def list_interfaces():
    bk = backend()
    rc, txt, err = _run(['ip', '-j', 'addr', 'show'], 10)
    if rc != 0:
        raise NetError(f'ip addr failed: {err.strip()}')
    links = json.loads(txt or '[]')
    rc, rtxt, _ = _try(['ip', '-j', '-4', 'route', 'show', 'default'], 10)
    routes = json.loads(rtxt or '[]') if rc == 0 else []
    nm = _nm_devices() if bk == 'networkmanager' else {}
    managed = _load_managed()
    out = []
    for l in links:
        name = l.get('ifname', '')
        if 'LOOPBACK' in (l.get('flags') or []) or name.startswith(SKIP_PREFIXES) or '@' in name:
            continue
        kind = _kind(name, l)
        if kind == 'virtual':
            continue
        addrs = [{'address': a['local'], 'prefix': a.get('prefixlen'), 'dynamic': bool(a.get('dynamic'))}
                 for a in l.get('addr_info') or [] if a.get('family') == 'inet']
        gws = [r for r in routes if r.get('dev') == name and r.get('gateway')]
        flags = l.get('flags') or []
        carrier = _read(os.path.join(SYS_NET, name, 'carrier'))
        speed = _read(os.path.join(SYS_NET, name, 'speed'))
        iface = {
            'name': name, 'kind': kind, 'mac': l.get('address') or '', 'mtu': l.get('mtu'),
            'up': 'UP' in flags, 'connected': (carrier == '1') if carrier else ('LOWER_UP' in flags),
            'speed': int(speed) if speed.lstrip('-').isdigit() and int(speed) > 0 else None,
            'addresses': addrs, 'gateway': gws[0]['gateway'] if gws else '',
            'dns': _dns_for(name, bk), 'nm_connection': (nm.get(name) or {}).get('connection', ''),
            'dns_config': None,      # DNS servers set by hand (None = unknown)
        }
        # how the address is set: from the network tool when it says, otherwise from the address flags
        mode = None
        if bk == 'networkmanager' and iface['nm_connection']:
            v4 = _nm_ipv4(iface['nm_connection'])
            mode = {'auto': 'dhcp', 'manual': 'static', 'disabled': 'disabled'}.get(v4.get('ipv4.method'))
            iface['dns_config'] = [d for d in re.split(r'[,\s]+', v4.get('ipv4.dns', '')) if d]
        elif bk == 'netplan' and name in managed:
            mode = managed[name].get('mode')
            iface['dns_config'] = list(managed[name].get('dns') or [])
        if mode is None:
            mode = 'dhcp' if any(a['dynamic'] for a in addrs) else ('static' if addrs else 'dhcp')
        iface['mode'] = mode
        iface['configurable'], iface['why_not'] = _configurable(iface, bk)
        out.append(iface)
    out.sort(key=lambda i: ({'ethernet': 0, 'wifi': 1, 'mobile': 2}.get(i['kind'], 3), i['name']))
    return out


def _configurable(iface, bk):
    if bk is None:
        return False, 'Neither NetworkManager nor netplan was found on this PC'
    if iface['kind'] == 'mobile':
        return False, 'The 4G/mobile adapter gets its address from the operator'
    if iface['kind'] == 'wifi' and bk == 'netplan':
        return False, 'Wi-Fi is set up outside Flxin RC on this PC (netplan)'
    if iface['kind'] == 'wifi' and not iface['nm_connection']:
        return False, 'Connect the Wi-Fi to a network first'
    return True, ''


def current_settings(iface):
    """The editable settings of an adapter as list_interfaces returns it."""
    a = next((x for x in iface['addresses'] if not x['dynamic']), None) or (iface['addresses'][0] if iface['addresses'] else None)
    static = iface['mode'] == 'static'
    dns = iface.get('dns_config')
    if dns is None:                       # not known: DHCP-given DNS must not become fixed DNS
        dns = list(iface['dns']) if static else []
    return {'mode': 'static' if static else 'dhcp',
            'address': a['address'] if a else '', 'prefix': a['prefix'] if a else 24,
            'gateway': iface['gateway'] if static else '', 'dns': list(dns)}


# ---------------------------------------------------------------- validate
def prefix_from(value):
    """'24', '/24' or '255.255.255.0' -> 24"""
    v = str(value or '').strip().lstrip('/')
    if not v:
        raise NetError('Subnet mask is required')
    if v.isdigit():
        p = int(v)
        if 1 <= p <= 32:
            return p
        raise NetError('Prefix length must be 1-32')
    try:
        return ipaddress.IPv4Network(f'0.0.0.0/{v}').prefixlen
    except ValueError:
        raise NetError(f'Invalid subnet mask: {v}')


def mask_from(prefix):
    return str(ipaddress.IPv4Network(f'0.0.0.0/{int(prefix)}').netmask)


def validate(s):
    """Returns clean settings: {'mode', 'address', 'prefix', 'gateway', 'dns'}."""
    mode = s.get('mode')
    if mode not in ('dhcp', 'static'):
        raise NetError('Choose DHCP or static')
    dns = s.get('dns') or []
    if isinstance(dns, str):
        dns = re.split(r'[\s,;]+', dns)
    clean_dns = []
    for d in dns:
        d = d.strip()
        if not d:
            continue
        try:
            clean_dns.append(str(ipaddress.IPv4Address(d)))
        except ValueError:
            raise NetError(f'Invalid DNS server: {d}')
    if len(clean_dns) > 3:
        raise NetError('Up to 3 DNS servers')
    out = {'mode': mode, 'address': '', 'prefix': None, 'gateway': '', 'dns': clean_dns}
    if mode == 'static':
        try:
            ip = ipaddress.IPv4Address((s.get('address') or '').strip())
        except ValueError:
            raise NetError('Invalid IP address')
        prefix = prefix_from(s.get('prefix') or s.get('netmask'))
        net = ipaddress.IPv4Network(f'{ip}/{prefix}', strict=False)
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or (prefix < 31 and ip in (net.network_address, net.broadcast_address)):
            raise NetError(f'{ip} cannot be used as the address of this PC')
        gw = (s.get('gateway') or '').strip()
        if gw:
            try:
                g = ipaddress.IPv4Address(gw)
            except ValueError:
                raise NetError('Invalid gateway')
            if g not in net:
                raise NetError(f'The gateway {g} is not in the subnet {net}')
            if g == ip:
                raise NetError('The gateway cannot be the PC\'s own address')
            gw = str(g)
        out.update(address=str(ip), prefix=prefix, gateway=gw)
    return out


# ---------------------------------------------------------------- apply: NetworkManager
def _nm_apply(iface, s):
    con = iface.get('nm_connection')
    if not con:
        con = f"flxin-{iface['name']}"
        _check(['nmcli', 'connection', 'add', 'type', 'ethernet', 'ifname', iface['name'], 'con-name', con,
                'connection.autoconnect', 'yes'])
    args = ['nmcli', 'connection', 'modify', con]
    if s['mode'] == 'dhcp':
        args += ['ipv4.method', 'auto', 'ipv4.addresses', '', 'ipv4.gateway', '']
    else:
        args += ['ipv4.method', 'manual', 'ipv4.addresses', f"{s['address']}/{s['prefix']}", 'ipv4.gateway', s['gateway']]
    args += ['ipv4.dns', ' '.join(s['dns']), 'ipv4.ignore-auto-dns', 'yes' if s['dns'] else 'no']
    _check(args)
    _check(['nmcli', 'connection', 'up', con], timeout=90)


# ---------------------------------------------------------------- apply: netplan
def _managed_path():
    return os.path.join(config_store.INSTANCE_DIR, 'network_managed.json')


def _load_managed():
    try:
        with open(_managed_path(), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_managed(m):
    os.makedirs(config_store.INSTANCE_DIR, exist_ok=True)
    with open(_managed_path(), 'w', encoding='utf-8') as f:
        json.dump(m, f, indent=1)


def _netplan_entry(s):
    e = {'dhcp4': s['mode'] == 'dhcp'}
    if s['mode'] == 'static':
        e['addresses'] = [f"{s['address']}/{s['prefix']}"]
        if s['gateway']:
            e['routes'] = [{'to': 'default', 'via': s['gateway']}]
    if s['dns']:
        e['nameservers'] = {'addresses': s['dns']}
        if s['mode'] == 'dhcp':
            e['dhcp4-overrides'] = {'use-dns': False}
    return e


def _netplan_take_over(name):
    """Remove the adapter from the other netplan files (a backup is kept), so their addresses do not
    add up with ours. Returns the files changed."""
    import yaml
    changed = []
    backup_dir = os.path.join(config_store.INSTANCE_DIR, 'netplan-backup')
    for fn in sorted(os.listdir(NETPLAN_DIR)):
        if fn == NETPLAN_FILE or not fn.endswith(('.yaml', '.yml')):
            continue
        path = os.path.join(NETPLAN_DIR, fn)
        try:
            with open(path, encoding='utf-8') as f:
                doc = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError):
            continue
        eth = ((doc.get('network') or {}).get('ethernets') or {})
        if name not in eth:
            continue
        os.makedirs(backup_dir, exist_ok=True)
        shutil.copy2(path, os.path.join(backup_dir, f"{fn}.{time.strftime('%Y%m%d-%H%M%S')}"))
        del eth[name]
        if not eth:
            doc['network'].pop('ethernets', None)
        with open(path, 'w', encoding='utf-8') as f:
            yaml.safe_dump(doc, f, default_flow_style=False, sort_keys=False)
        changed.append(fn)
    return changed


def _netplan_apply(iface, s):
    import yaml
    managed = _load_managed()
    _netplan_take_over(iface['name'])
    managed[iface['name']] = dict(s)
    doc = {'network': {'version': 2, 'ethernets': {n: _netplan_entry(v) for n, v in sorted(managed.items())}}}
    path = os.path.join(NETPLAN_DIR, NETPLAN_FILE)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write('# Written by Flxin RC (Network page). Changes made here by hand are replaced.\n')
        yaml.safe_dump(doc, f, default_flow_style=False, sort_keys=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    _save_managed(managed)
    _check(['netplan', 'generate'])
    _check(['netplan', 'apply'], timeout=120)


def apply(iface, settings):
    bk = backend()
    if bk == 'networkmanager':
        _nm_apply(iface, settings)
    elif bk == 'netplan':
        _netplan_apply(iface, settings)
    else:
        raise NetError('Neither NetworkManager nor netplan was found on this PC')


# ---------------------------------------------------------------- change with a safety timer
class NetworkChanger:
    def __init__(self, log_event, confirm_seconds=CONFIRM_SECONDS):
        self.log_event = log_event
        self.confirm_seconds = confirm_seconds
        self.pending = None          # {'name', 'new', 'previous', 'deadline', 'state', 'error', 'username'}
        self._lock = threading.Lock()
        self._cancel = threading.Event()

    def status(self):
        p = copy.deepcopy(self.pending)
        if p:
            p['seconds_left'] = max(0, int(p['deadline'] - time.time())) if p['state'] == 'waiting' else 0
        return p

    def change(self, iface, new, username=None):
        with self._lock:
            if self.pending and self.pending['state'] in ('applying', 'waiting'):
                raise NetError(f"A change to {self.pending['name']} is still waiting to be kept or undone")
            previous = current_settings(iface)
            self._cancel = threading.Event()
            self._iface = iface
            self.pending = {'name': iface['name'], 'new': new, 'previous': previous, 'state': 'applying',
                            'deadline': time.time() + self.confirm_seconds, 'error': None, 'username': username}
        threading.Thread(target=self._worker, args=(iface, new, previous, username, self._cancel), daemon=True,
                         name='rc-net-change').start()

    def _worker(self, iface, new, previous, username, cancel):
        time.sleep(1.0)                      # let the web response reach the browser first
        name = iface['name']
        try:
            apply(iface, new)
        except Exception as e:
            self.pending.update(state='failed', error=str(e))
            self.log_event('error', 'network', f'Network: applying {describe(new)} to {name} failed: {e}', username=username)
            try:
                apply(iface, previous)
            except Exception:
                pass
            return
        self.pending['deadline'] = time.time() + self.confirm_seconds
        self.pending['state'] = 'waiting'
        self.log_event('info', 'network', f'Network: {name} set to {describe(new)}; waiting for confirmation', username=username)
        if cancel.wait(self.confirm_seconds):
            return                            # kept or reverted by the user
        self.pending['state'] = 'reverting'
        self.log_event('warning', 'network', f'Network: {name} change was not confirmed in {self.confirm_seconds} s; '
                                             f'putting back {describe(previous)}', username=username)
        try:
            apply(iface, previous)
            self.pending['state'] = 'reverted'
        except Exception as e:
            self.pending.update(state='failed', error=f'Could not put back the previous settings: {e}')
            self.log_event('error', 'network', f'Network: reverting {name} failed: {e}', username=username)

    def keep(self, username=None):
        p = self.pending
        if not p or p['state'] != 'waiting':
            raise NetError('No change is waiting for confirmation')
        p['state'] = 'kept'
        self._cancel.set()
        self.log_event('info', 'network', f"Network: {p['name']} settings kept ({describe(p['new'])})", username=username)

    def undo(self, username=None):
        iface = self._iface
        p = self.pending
        if not p or p['state'] != 'waiting':
            raise NetError('No change is waiting for confirmation')
        p['state'] = 'reverting'
        self._cancel.set()

        def run():
            try:
                apply(iface, p['previous'])
                p['state'] = 'reverted'
                self.log_event('info', 'network', f"Network: {p['name']} change undone", username=username)
            except Exception as e:
                p.update(state='failed', error=f'Could not put back the previous settings: {e}')
        threading.Thread(target=run, daemon=True).start()


def describe(s):
    if s['mode'] == 'dhcp':
        return 'DHCP' + (f" (DNS {', '.join(s['dns'])})" if s.get('dns') else '')
    return f"{s['address']}/{s['prefix']}" + (f" gw {s['gateway']}" if s.get('gateway') else '') + \
        (f" DNS {', '.join(s['dns'])}" if s.get('dns') else '')


def hostname():
    import socket
    return socket.gethostname()
