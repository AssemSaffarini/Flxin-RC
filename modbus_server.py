"""Modbus TCP server of Flxin RC: the same points as the OPC UA server.

Every point found in live_points gets a fixed slot number the first time it is seen. The slot
never changes afterwards (kept in instance/modbus_map.json), so SCADA addresses stay valid when
points or loggers are added or removed.

  Holding registers  2*slot, 2*slot+1   value as 32-bit float (read; write for writable points)
  Input registers    2*slot, 2*slot+1   same value, read-only
  Coils              slot               boolean points only (read; write for writable points)
  Discrete inputs    slot               boolean points only, read-only

Addresses are 0-based (holding register 0 = 40001 in 1-based SCADA notation). Any unit id is
answered. A point without a value reads as NaN (registers) or 0 (bits).

Writes go through monitor.submit_write exactly like OPC and web writes; a refused write is
answered with Modbus exception 03 (illegal data value). A float written with two single-register
writes (FC06) is sent once both halves have arrived within 5 seconds.
"""
import asyncio
import json
import math
import os
import struct
import threading
import time

from pymodbus.datastore import ModbusServerContext, ModbusSlaveContext
from pymodbus.datastore.store import BaseModbusDataBlock
from pymodbus.device import ModbusDeviceIdentification
from pymodbus.pdu import ExceptionResponse
from pymodbus.server import ModbusTcpServer

import config_store
from monitor import WriteRejected

ILLEGAL_ADDRESS = 2
ILLEGAL_VALUE = 3
HALF_WRITE_WINDOW = 5.0
MAP_PATH = os.path.join(config_store.INSTANCE_DIR, 'modbus_map.json')


def encode_float(v, word_order='ABCD'):
    """float -> [reg, reg]. ABCD: high word first (big-endian); CDAB: low word first."""
    if v is None:
        v = float('nan')
    try:
        raw = struct.pack('>f', float(v))
    except (OverflowError, ValueError, TypeError):
        raw = struct.pack('>f', float('nan'))
    hi, lo = struct.unpack('>HH', raw)
    return [lo, hi] if word_order == 'CDAB' else [hi, lo]


def decode_float(regs, word_order='ABCD'):
    hi, lo = (regs[1], regs[0]) if word_order == 'CDAB' else (regs[0], regs[1])
    return struct.unpack('>f', struct.pack('>HH', hi, lo))[0]


class AddressMap:
    """point key ('gateway_id:point_id') -> slot, saved to disk."""

    def __init__(self, path=MAP_PATH):
        self.path = path
        self._lock = threading.RLock()
        self.slots = {}
        try:
            with open(path, encoding='utf-8') as f:
                self.slots = {k: int(v) for k, v in (json.load(f).get('slots') or {}).items()}
        except (OSError, ValueError):
            self.slots = {}
        self.by_slot = {v: k for k, v in self.slots.items()}

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump({'slots': self.slots}, f, indent=1)
        os.replace(tmp, self.path)

    def assign(self, keys):
        """Give new keys the next free slots (in a stable order). Returns the number added."""
        with self._lock:
            new = [k for k in keys if k not in self.slots]
            if not new:
                return 0
            nxt = max(self.slots.values(), default=-1) + 1
            for k in sorted(new, key=_sort_key):
                self.slots[k] = nxt
                self.by_slot[nxt] = k
                nxt += 1
            self._save()
            return len(new)

    def release(self, keep_keys):
        """Forget slots of points that no longer exist. Returns how many were released."""
        with self._lock:
            gone = [k for k in self.slots if k not in keep_keys]
            for k in gone:
                self.by_slot.pop(self.slots.pop(k), None)
            if gone:
                self._save()
            return len(gone)


def _sort_key(key):
    gid, _, pid = key.partition(':')
    try:
        return (gid, int(pid))
    except ValueError:
        return (gid, 0)


class _Block(BaseModbusDataBlock):
    """One Modbus table, computed live from the monitor state."""

    def __init__(self, server, kind):
        self.server, self.kind = server, kind     # kind: 'h' holding, 'i' input, 'c' coil, 'd' discrete
        self.address, self.default_value, self.values = 0, 0, {}

    # ---- helpers
    def _point_at(self, slot):
        key = self.server.map.by_slot.get(slot)
        return self.server.monitor.state['points'].get(key) if key else None

    def _reg_points(self, address, count):
        """[(slot, point)] covering registers address..address+count-1, or None if any is unmapped."""
        out = []
        for slot in range(address // 2, (address + count - 1) // 2 + 1):
            p = self._point_at(slot)
            if p is None:
                return None
            out.append((slot, p))
        return out

    # ---- pymodbus interface
    def validate(self, address, count=1):
        if address < 0 or count < 1 or address + count > 65536:
            return False
        if self.kind in ('h', 'i'):
            return self._reg_points(address, count) is not None
        for a in range(address, address + count):
            p = self._point_at(a)
            if p is None or not p['is_bool']:
                return False
        return True

    def getValues(self, address, count=1):
        wo = self.server.word_order
        if self.kind in ('h', 'i'):
            regs = []
            for slot in range(address // 2, (address + count - 1) // 2 + 1):
                p = self._point_at(slot)
                pair = encode_float(p.get('value') if p else None, wo)
                regs.extend(pair)
            start = address - (address // 2) * 2
            return regs[start:start + count]
        out = []
        for a in range(address, address + count):
            p = self._point_at(a)
            v = p.get('value') if p else None
            out.append(bool(v) if v is not None and not (isinstance(v, float) and math.isnan(v)) else False)
        return out

    def setValues(self, address, values):
        """Returns None when accepted, or a Modbus exception code."""
        if self.kind in ('i', 'd'):
            return ILLEGAL_ADDRESS
        return self.server.handle_write(self.kind, address, list(values))


class _Context(ModbusSlaveContext):
    def __init__(self, server):
        super().__init__(di=_Block(server, 'd'), co=_Block(server, 'c'), hr=_Block(server, 'h'),
                         ir=_Block(server, 'i'), zero_mode=True)

    def setValues(self, fc_as_hex, address, values):
        """A refused write becomes a Modbus exception response for this function code."""
        code = self.store[self.decode(fc_as_hex)].setValues(address, values)
        if code:
            return ExceptionResponse(fc_as_hex, code)
        return None


class RCModbusServer:
    def __init__(self, monitor, log_event, map_path=None):
        self.monitor = monitor
        self.log_event = log_event
        self.map = AddressMap(map_path or MAP_PATH)
        self.word_order = 'ABCD'
        self.allow_writes = True
        self.status = {'running': False, 'endpoint': None, 'error': None, 'clients': 0,
                       'writes_queued': 0, 'writes_rejected': 0}
        self._loop = None
        self._thread = None
        self._server = None
        self._lock = threading.Lock()
        self._halves = {}     # slot -> {'regs': [a, b], 'got': {0: t, 1: t}}
        monitor.listeners.append(self.sync)
        self.sync(monitor.state)

    # ---- address map
    def sync(self, state):
        added = self.map.assign(list(state.get('points', {}).keys()))
        if added and self.status['running']:
            self.log_event('info', 'modbus', f'Modbus: {added} new point(s) got addresses')

    def release_unused(self):
        return self.map.release(set(self.monitor.state['points'].keys()))

    def address_rows(self, points):
        rows = []
        for key, slot in sorted(self.map.slots.items(), key=lambda kv: kv[1]):
            p = points.get(key)
            gid, _, pid = key.partition(':')
            hr = 2 * slot
            rows.append({
                'key': key, 'slot': slot, 'gateway_id': gid, 'point_id': pid, 'in_use': p is not None,
                'logger_name': p['logger_name'] if p else '', 'device_name': p['device_name'] if p else '',
                'point_name': p['point_name'] if p else '(point no longer exists)',
                'data_type': p['data_type'] if p else '', 'is_bool': bool(p and p['is_bool']),
                'writable': bool(p and p['writable']), 'value': p.get('value') if p else None,
                'value_ts': p.get('value_ts') if p else None,
                'pending_value': p.get('pending_value') if p else None, 'rc_write': p.get('rc_write') if p else 0,
                'write_ts': p.get('write_ts') if p else None,
                'write_status': p.get('write_status') if p else None,
                'hr': hr, 'hr_1': 40001 + hr, 'ir_1': 30001 + hr,
                'coil': slot if p and p['is_bool'] else None,
                'coil_1': slot + 1 if p and p['is_bool'] else None,
                'di_1': 10001 + slot if p and p['is_bool'] else None,
            })
        return rows

    # ---- writes (called from the Modbus thread)
    def handle_write(self, kind, address, values):
        if not self.allow_writes:
            return self._reject('Modbus writes are turned off in Flxin RC')
        now = time.time()
        writes = []   # (point, value)
        if kind == 'c':
            for i, bit in enumerate(values):
                p = self._point(address + i)
                writes.append((p, bool(bit)))
        else:
            first, last = address // 2, (address + len(values) - 1) // 2
            for slot in range(first, last + 1):
                p = self._point(slot)
                lo_reg, hi_reg = 2 * slot, 2 * slot + 1
                h = self._halves.get(slot)
                if not h or now - min(h['got'].values(), default=now) > HALF_WRITE_WINDOW:
                    h = {'regs': encode_float(p.get('value'), self.word_order), 'got': {}}
                for reg in (lo_reg, hi_reg):
                    i = reg - address
                    if 0 <= i < len(values):
                        h['regs'][reg - lo_reg] = values[i]
                        h['got'][reg - lo_reg] = now
                if len(h['got']) < 2:
                    if not p['writable']:
                        return self._reject(f"Point '{p['point_name']}' is not writable", p)
                    self._halves[slot] = h          # wait for the other half (FC06)
                    continue
                self._halves.pop(slot, None)
                v = decode_float(h['regs'], self.word_order)
                if p['is_bool']:
                    v = 1.0 if v else 0.0
                writes.append((p, v))
        for p, v in writes:      # check everything before sending anything
            try:
                self.monitor.validate_write(p['gateway_id'], p['point_id'], v)
            except WriteRejected as e:
                return self._reject(str(e), p, v)
        for p, v in writes:
            try:
                self.monitor.submit_write(p['gateway_id'], p['point_id'], v, 'Modbus')
                self.status['writes_queued'] += 1
            except WriteRejected as e:
                self.status['writes_rejected'] += 1
                return ILLEGAL_VALUE
        return None

    def _point(self, slot):
        return self.monitor.state['points'][self.map.by_slot[slot]]

    def _reject(self, why, p=None, v=None):
        self.status['writes_rejected'] += 1
        where = f" to {p['logger_name']} / {p['device_name']} / {p['point_name']}" if p else ''
        self.log_event('warning', 'modbus', f'Modbus write{where} refused: {why}',
                       gateway_id=p['gateway_id'] if p else None)
        return ILLEGAL_VALUE

    # ---- server
    def start(self, mb_cfg):
        with self._lock:
            self.stop()
            self.word_order = 'CDAB' if mb_cfg.get('word_order') == 'CDAB' else 'ABCD'
            self.allow_writes = bool(mb_cfg.get('allow_writes', True))
            if not mb_cfg.get('enabled'):
                self.status.update(running=False, endpoint=None, error=None)
                return
            host, port = mb_cfg.get('host') or '0.0.0.0', int(mb_cfg.get('port') or 502)
            endpoint = f'{host}:{port}'
            started = threading.Event()
            self._thread = threading.Thread(target=self._run, args=(host, port, started), daemon=True,
                                            name='rc-modbus')
            self._thread.start()
            started.wait(10)
            if self.status['running']:
                self.status.update(endpoint=endpoint, error=None)
                self.log_event('info', 'modbus', f'Modbus TCP server started at {endpoint} '
                                                 f'({len(self.map.slots)} point address(es), word order {self.word_order})')
            else:
                self.status.update(endpoint=endpoint)
                self.log_event('error', 'modbus', f"Modbus TCP server could not start at {endpoint}: {self.status['error']}")

    def _run(self, host, port, started):
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)

        async def main():
            identity = ModbusDeviceIdentification(info_name={'VendorName': 'Flxin', 'ProductName': 'Flxin RC',
                                                             'ModelName': 'Flxin Remote Connect'})
            ctx = ModbusServerContext(slaves=_Context(self), single=True)
            self._server = ModbusTcpServer(ctx, identity=identity, address=(host, port))
            try:
                await self._server.transport_listen()
                if not self._server.transport:
                    raise OSError(f'port {port} could not be opened (in use, or needs root below 1024)')
            except Exception as e:
                self.status.update(running=False, error=str(e) or e.__class__.__name__)
                started.set()
                return
            self.status.update(running=True, error=None)
            started.set()
            await self._server.serving

        try:
            loop.run_until_complete(main())
        except Exception as e:
            self.status.update(running=False, error=str(e))
            started.set()
        finally:
            self.status['running'] = False
            try:
                loop.close()
            except Exception:
                pass

    def stop(self):
        loop, srv = self._loop, self._server
        if loop and srv and self._thread and self._thread.is_alive():
            try:
                asyncio.run_coroutine_threadsafe(srv.shutdown(), loop).result(5)
            except Exception:
                pass
            self._thread.join(5)
        self._server = self._loop = self._thread = None
        if self.status['running']:
            self.log_event('info', 'modbus', 'Modbus TCP server stopped')
        self.status.update(running=False)
