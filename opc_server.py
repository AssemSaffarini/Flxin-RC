"""OPC UA server of Flxin RC.

Address space (namespace urn:flxin:rc), with stable string NodeIds:
  Objects/FlxinRC
    DatabaseConnected                              ns=2;s=rc.DatabaseConnected
    <Logger name>                                  ns=2;s=<gateway_id>
      GatewayId, Online, LastSeen, Points          ns=2;s=<gateway_id>.Online ...
      <Device name>                                ns=2;s=<gateway_id>.dev<device_id>
        <point name>_<point id>                    ns=2;s=<gateway_id>.<point_id>
          Value       (read-only)                  ns=2;s=<gateway_id>.<point_id>.Value
          Timestamp   (read-only)                  ns=2;s=<gateway_id>.<point_id>.Timestamp
          Setpoint    (writable points only)       ns=2;s=<gateway_id>.<point_id>.Setpoint
          WriteStatus (writable points only)       ns=2;s=<gateway_id>.<point_id>.WriteStatus

A client write to Setpoint is checked at once (the client gets a Bad status code when it
is refused), then flagged in the database (value + rc_write = 1). The logger applies it at
its next heartbeat and WriteStatus shows the result. Writes require an OPC username/password.
"""
import queue
import threading
import time

from opcua import Server, ua

from monitor import WriteRejected

_AUTH = {'username': '', 'password': ''}      # read by the patched activate_session
_patched = False


def _patch_session_class(log_event):
    """Patch the library's session class once: credential check and client-write hook."""
    global _patched
    if _patched:
        return
    from opcua.common import utils as ua_utils
    from opcua.server.internal_server import InternalSession, SessionState

    orig_activate = InternalSession.activate_session
    orig_write = InternalSession.write

    def activate_session(self, params):
        if not _AUTH['username']:
            self.flxin_user = None              # anonymous: read-only
            return orig_activate(self, params)
        result = ua.ActivateSessionResult()
        if self.state != SessionState.Created:
            raise ua_utils.ServiceError(ua.StatusCodes.BadSessionIdInvalid)
        self.nonce = ua_utils.create_nonce(32)
        result.ServerNonce = self.nonce
        for _ in params.ClientSoftwareCertificates:
            result.Results.append(ua.StatusCode())
        token = params.UserIdentityToken
        if not isinstance(token, ua.UserNameIdentityToken):
            log_event('warning', 'opc', 'OPC UA: anonymous login refused')
            raise ua_utils.ServiceError(ua.StatusCodes.BadUserAccessDenied)
        pwd = token.Password
        if isinstance(pwd, (bytes, bytearray)):
            try:
                pwd = pwd.decode('utf-8')
            except Exception:
                raise ua_utils.ServiceError(ua.StatusCodes.BadUserAccessDenied)
        if token.UserName != _AUTH['username'] or pwd != _AUTH['password']:
            log_event('warning', 'opc', f"OPC UA: login refused for user '{token.UserName}'")
            raise ua_utils.ServiceError(ua.StatusCodes.BadUserAccessDenied)
        self.state = SessionState.Activated
        self.flxin_user = token.UserName
        log_event('info', 'opc', f"OPC UA: client logged in as '{token.UserName}'", username=token.UserName)
        return result

    def write(self, params):
        guard = getattr(InternalSession, '_flxin_guard', None)
        if guard is None or self is getattr(self.iserver, 'isession', None):
            return orig_write(self, params)      # the RC's own updates
        return guard(self, params, orig_write)

    InternalSession.activate_session = activate_session
    InternalSession.write = write
    _patched = True


class RCOpcServer:
    def __init__(self, monitor, log_event):
        self.monitor = monitor
        self.log_event = log_event
        self.server = None
        self.idx = None
        self.status = {'running': False, 'endpoint': None, 'error': None, 'writes_queued': 0, 'writes_rejected': 0}
        self._lock = threading.RLock()
        self._cfg = None
        self._nodes = {}           # NodeId string -> Node
        self._point_meta = {}      # point key -> (logger name, device folder id, point browse name, is_bool, writable)
        self._setpoints = {}       # Setpoint NodeId -> (gateway_id, point_id)
        self._logger_names = {}    # gateway_id -> name its node was created with
        self._last = {}            # node key -> value last set
        self._full_at = 0.0        # when every node was last refreshed
        self._full = True
        self._queue = queue.Queue()
        self._worker = None
        monitor.listeners.append(self.sync)

    # ---------------- lifecycle ----------------
    def start(self, opc_cfg):
        with self._lock:
            self.stop()
            self._cfg = dict(opc_cfg)
            if not opc_cfg.get('enabled'):
                self.status.update(running=False, endpoint=None, error=None)
                return False
            endpoint = f"opc.tcp://{opc_cfg['host']}:{int(opc_cfg['port'])}/{opc_cfg['path'].strip('/')}"
            try:
                _patch_session_class(self.log_event)
                _AUTH['username'] = opc_cfg.get('username') or ''
                _AUTH['password'] = opc_cfg.get('password') or ''
                srv = Server()
                srv.set_endpoint(endpoint)
                srv.set_server_name(opc_cfg.get('server_name') or 'Flxin RC OPC UA Server')
                srv.set_security_policy([ua.SecurityPolicyType.NoSecurity])
                if not _AUTH['username']:
                    srv.user_manager.allow_remote_admin = True
                self.idx = srv.register_namespace(opc_cfg.get('namespace_uri') or 'urn:flxin:rc')
                self._nodes.clear(); self._point_meta.clear(); self._setpoints.clear(); self._logger_names.clear(); self._last.clear(); self._full_at = 0.0
                root = srv.get_objects_node().add_folder(self._nid('FlxinRC'), self._qn('FlxinRC'))
                self._nodes['FlxinRC'] = root
                self._nodes['rc.DatabaseConnected'] = root.add_variable(
                    self._nid('rc.DatabaseConnected'), self._qn('DatabaseConnected'), False, ua.VariantType.Boolean)
                from opcua.server.internal_server import InternalSession
                InternalSession._flxin_guard = staticmethod(self._guarded_write)
                srv.start()
                self.server = srv
                self._ensure_worker()
                self.status.update(running=True, endpoint=endpoint, error=None)
                auth = f"login required (user '{_AUTH['username']}')" if _AUTH['username'] else 'anonymous, read-only'
                self.log_event('info', 'opc', f'OPC UA server started at {endpoint} ({auth})')
            except Exception as e:
                self.server = None
                self.status.update(running=False, endpoint=endpoint, error=str(e))
                self.log_event('error', 'opc', f'OPC UA server failed to start at {endpoint}: {e}')
                return False
        self.sync(self.monitor.state)
        return True

    def stop(self):
        with self._lock:
            if self.server is not None:
                try:
                    self.server.stop()
                except Exception:
                    pass
                self.server = None
                self.log_event('info', 'opc', 'OPC UA server stopped')
            self.status.update(running=False)
            self._nodes.clear(); self._point_meta.clear(); self._setpoints.clear(); self._logger_names.clear(); self._last.clear(); self._full_at = 0.0

    # ---------------- helpers ----------------
    def _nid(self, s):
        return ua.NodeId(s, self.idx)

    def _qn(self, name):
        return ua.QualifiedName(str(name), self.idx)

    def _set(self, key, value, vtype):
        node = self._nodes.get(key)
        if node is None or value is None:
            return
        # MQTT refreshes several times a second: between full refreshes only touch what changed
        if not self._full and self._last.get(key) == value:
            return
        self._last[key] = value
        try:
            node.set_value(ua.Variant(value, vtype))
        except Exception:
            pass

    def _delete(self, prefix):
        """Delete the node `prefix` and forget it and everything under it."""
        node = self._nodes.get(prefix)
        if node is not None:
            try:
                node.delete(recursive=True)
            except Exception:
                pass
        if '.' not in prefix:
            for k in [k for k in self._point_meta if k.startswith(prefix + ':')]:
                self._point_meta.pop(k, None)
        for k in [k for k in self._nodes if k == prefix or k.startswith(prefix + '.')]:
            self._nodes.pop(k, None)
            self._last.pop(k, None)
        for nid in [n for n, v in self._setpoints.items() if f'{v[0]}.{v[1]}' == prefix or str(v[0]) == prefix]:
            self._setpoints.pop(nid, None)

    # ---------------- address space ----------------
    def sync(self, state):
        with self._lock:
            if self.server is None:
                return
            root = self._nodes['FlxinRC']
            self._full = time.monotonic() - self._full_at >= 4
            if self._full:
                self._full_at = time.monotonic()
            self._set('rc.DatabaseConnected', bool(state['db']['connected']), ua.VariantType.Boolean)
            loggers, points = state['loggers'], state['points']

            # loggers
            for gid in [k for k in list(self._nodes) if '.' not in k and k != 'FlxinRC' and k not in loggers]:
                self._delete(gid)
            for gid, lg in loggers.items():
                if gid in self._nodes and self._logger_names.get(gid) != lg['name']:
                    self._delete(gid)                 # renamed: rebuild with the new name
                    for k in [k for k in self._point_meta if k.startswith(gid + ':')]:
                        self._point_meta.pop(k, None)
                if gid not in self._nodes:
                    self._logger_names[gid] = lg['name']
                    obj = root.add_object(self._nid(gid), self._qn(lg['name']))
                    self._nodes[gid] = obj
                    self._nodes[f'{gid}.GatewayId'] = obj.add_variable(self._nid(f'{gid}.GatewayId'), self._qn('GatewayId'), gid, ua.VariantType.String)
                    self._nodes[f'{gid}.Online'] = obj.add_variable(self._nid(f'{gid}.Online'), self._qn('Online'), False, ua.VariantType.Boolean)
                    self._nodes[f'{gid}.LastSeen'] = obj.add_variable(self._nid(f'{gid}.LastSeen'), self._qn('LastSeen'), '', ua.VariantType.String)
                    self._nodes[f'{gid}.Points'] = obj.add_variable(self._nid(f'{gid}.Points'), self._qn('Points'), 0, ua.VariantType.Int32)
                self._set(f'{gid}.Online', bool(lg['online'] and not lg.get('db_unreachable')), ua.VariantType.Boolean)
                self._set(f'{gid}.LastSeen', lg['last_seen'] or '', ua.VariantType.String)
                self._set(f'{gid}.Points', int(lg['points']), ua.VariantType.Int32)

            # points
            for key in [k for k in self._point_meta if k not in points]:
                gid, pid = key.split(':')
                self._delete(f'{gid}.{pid}')
                self._point_meta.pop(key, None)
            for key, p in points.items():
                gid, pid = p['gateway_id'], p['point_id']
                if gid not in self._nodes:
                    continue
                base = f'{gid}.{pid}'
                dev_key = f"{gid}.dev{p['device_id']}"
                meta = (dev_key, p['device_name'], f"{p['point_name']}_{pid}", p['is_bool'], p['writable'])
                if self._point_meta.get(key) not in (None, meta):
                    self._delete(base)              # renamed / type changed: rebuild
                    self._point_meta.pop(key, None)
                if dev_key not in self._nodes:
                    self._nodes[dev_key] = self._nodes[gid].add_folder(self._nid(dev_key), self._qn(p['device_name'] or f"Device {p['device_id']}"))
                if key not in self._point_meta:
                    obj = self._nodes[dev_key].add_object(self._nid(base), self._qn(meta[2]))
                    self._nodes[base] = obj
                    vtype = ua.VariantType.Boolean if p['is_bool'] else ua.VariantType.Double
                    init = False if p['is_bool'] else 0.0
                    self._nodes[f'{base}.Value'] = obj.add_variable(self._nid(f'{base}.Value'), self._qn('Value'), init, vtype)
                    self._nodes[f'{base}.Timestamp'] = obj.add_variable(self._nid(f'{base}.Timestamp'), self._qn('Timestamp'), '', ua.VariantType.String)
                    if p['writable']:
                        sp = obj.add_variable(self._nid(f'{base}.Setpoint'), self._qn('Setpoint'), init, vtype)
                        sp.set_writable()
                        self._nodes[f'{base}.Setpoint'] = sp
                        self._nodes[f'{base}.WriteStatus'] = obj.add_variable(self._nid(f'{base}.WriteStatus'), self._qn('WriteStatus'), '', ua.VariantType.String)
                        self._setpoints[sp.nodeid] = (gid, pid)
                    self._point_meta[key] = meta
                if p['value'] is not None:
                    if p['is_bool']:
                        self._set(f'{base}.Value', bool(p['value']), ua.VariantType.Boolean)
                    else:
                        self._set(f'{base}.Value', float(p['value']), ua.VariantType.Double)
                self._set(f'{base}.Timestamp', p['value_ts'] or '', ua.VariantType.String)
                if p['writable'] and p['write_status']:
                    self._set(f'{base}.WriteStatus', p['write_status'], ua.VariantType.String)
            # empty device folders
            used = {f"{p['gateway_id']}.dev{p['device_id']}" for p in points.values()}
            for k in [k for k in self._nodes if '.dev' in k and k.count('.') == 1 and k not in used]:
                self._delete(k)

    # ---------------- address list (GUI) ----------------
    def address_rows(self, points):
        """OPC addresses of every point, for the GUI and CSV export. The NodeIds are fixed
        (logger id + point id), so they are shown even while the server is stopped."""
        ns = self.idx if self.idx is not None else 2
        with self._lock:
            in_server = set(self._point_meta) if self.server is not None else set()
        rows = []
        for p in points.values():
            base = f"{p['gateway_id']}.{p['point_id']}"
            dev = p['device_name'] or f"Device {p['device_id']}"
            rows.append({
                'key': p['key'], 'gateway_id': p['gateway_id'], 'logger_name': p['logger_name'],
                'device_name': dev, 'point_id': p['point_id'], 'point_name': p['point_name'],
                'data_type': p['data_type'], 'opc_type': 'Boolean' if p['is_bool'] else 'Double',
                'writable': p['writable'], 'value': p['value'], 'value_ts': p['value_ts'],
                'rc_write': p['rc_write'], 'pending_value': p['pending_value'], 'write_status': p['write_status'],
                'write_ts': p['write_ts'], 'device_id': p['device_id'],
                'in_server': p['key'] in in_server,
                'browse_path': f"Objects/FlxinRC/{p['logger_name']}/{dev}/{p['point_name']}_{p['point_id']}",
                'value_node': f'ns={ns};s={base}.Value',
                'timestamp_node': f'ns={ns};s={base}.Timestamp',
                'setpoint_node': f'ns={ns};s={base}.Setpoint' if p['writable'] else None,
                'write_status_node': f'ns={ns};s={base}.WriteStatus' if p['writable'] else None,
            })
        rows.sort(key=lambda r: (r['logger_name'].lower(), r['device_name'].lower(), r['point_id']))
        return rows

    # ---------------- client writes ----------------
    def _guarded_write(self, session, params, lib_write):
        cfg = self._cfg or {}
        user = getattr(session, 'flxin_user', None)
        results = [None] * len(params.NodesToWrite)
        passthrough, queued = [], []
        for i, wv in enumerate(params.NodesToWrite):
            nid = wv.NodeId
            target = self._setpoints.get(nid)
            if target is not None and wv.AttributeId == ua.AttributeIds.Value:
                gid, pid = target
                try:
                    value = wv.Value.Value.Value
                except Exception:
                    value = None
                code = None
                if not cfg.get('allow_writes', True):
                    code, msg = ua.StatusCodes.BadNotWritable, 'OPC writes are disabled in Flxin RC'
                elif not user:
                    code, msg = ua.StatusCodes.BadUserAccessDenied, 'OPC writes need a login (set an OPC username/password in Flxin RC)'
                else:
                    try:
                        self.monitor.validate_write(gid, pid, value)
                    except WriteRejected as e:
                        code = {'unknown': ua.StatusCodes.BadNodeIdUnknown, 'invalid': ua.StatusCodes.BadOutOfRange,
                                'offline': ua.StatusCodes.BadNoCommunication,
                                'busy': ua.StatusCodes.BadInvalidState,
                                'database': ua.StatusCodes.BadNoCommunication}.get(e.kind, ua.StatusCodes.BadNotWritable)
                        msg = str(e)
                if code is not None:
                    results[i] = ua.StatusCode(code)
                    self.status['writes_rejected'] += 1
                    self._set(f'{gid}.{pid}.WriteStatus', f'REJECTED: {msg}', ua.VariantType.String)
                    self.log_event('warning', 'write', f'OPC write of {value!r} to point {pid} rejected: {msg}',
                                   gateway_id=gid, username=user)
                else:
                    passthrough.append(i)
                    queued.append((i, gid, pid, value))
            elif getattr(nid, 'NamespaceIndex', None) == self.idx:
                results[i] = ua.StatusCode(ua.StatusCodes.BadNotWritable)
            else:
                passthrough.append(i)
        if passthrough:
            sub = ua.WriteParameters()
            sub.NodesToWrite = [params.NodesToWrite[i] for i in passthrough]
            for i, r in zip(passthrough, lib_write(session, sub)):
                results[i] = r
        for i, gid, pid, value in queued:
            if results[i] is not None and results[i].is_good():
                self._queue.put((gid, pid, value, user))
                self.status['writes_queued'] += 1
        return results

    def _ensure_worker(self):
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._work, name='rc-opc-writes', daemon=True)
            self._worker.start()

    def _work(self):
        while True:
            gid, pid, value, user = self._queue.get()
            key = f'{gid}.{pid}.WriteStatus'
            try:
                self._set(key, f'PENDING {value}', ua.VariantType.String)     # first: over MQTT the answer is fast
                self.monitor.submit_write(gid, pid, value, source='OPC UA', username=user)
            except WriteRejected as e:
                self._set(key, f'REJECTED: {e}', ua.VariantType.String)
            except Exception as e:
                self._set(key, f'FAILED: {e}', ua.VariantType.String)
                self.log_event('error', 'opc', f'OPC write worker error: {e}', gateway_id=gid, username=user)
            finally:
                self._queue.task_done()
