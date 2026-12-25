"""The latest messages between a logger and Flxin RC, kept in memory for the web page.

The same file is used in Flxin-RC and Flxin-Datalogger-DL101. Heartbeats and clock messages are
counted separately, so they cannot push out the values and writes.
"""
import collections
import itertools
import json
import threading
from datetime import datetime

ROUTINE = ('hb', 'time')
KEEP, KEEP_ROUTINE = 60, 10
MAX_PAYLOAD = 4000


def values_text(rows, names, full=False):
    """rows: [[point_id, value, ...], ...] -> 'pump = 1, temperature = 21.5 and 3 more'"""
    if full:
        return f'All values ({len(rows)} points)'
    parts = [f"{names.get(r[0]) or 'point %s' % r[0]} = {'no value' if r[1] is None else format(r[1], '.10g')}" for r in rows[:4]]
    return ', '.join(parts) + (f' and {len(rows) - 4} more' if len(rows) > 4 else '')


class MessageLog:
    def __init__(self):
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._logs = {}

    def add(self, key, direction, kind, text, payload=None):
        """direction: 'in' (received) | 'out' (sent). Must never disturb the caller."""
        try:
            if isinstance(payload, (bytes, bytearray)):
                payload = bytes(payload[:MAX_PAYLOAD + 1]).decode('utf-8', 'replace')
            elif payload is not None and not isinstance(payload, str):
                payload = json.dumps(payload, default=str, ensure_ascii=False)
            if payload and len(payload) > MAX_PAYLOAD:
                payload = payload[:MAX_PAYLOAD] + ' ...'
            with self._lock:
                routine, other = self._logs.setdefault(key, (collections.deque(maxlen=KEEP_ROUTINE),
                                                             collections.deque(maxlen=KEEP)))
                (routine if kind in ROUTINE else other).append(
                    {'id': next(self._ids), 'ts': datetime.now(), 'dir': direction, 'kind': kind,
                     'text': str(text)[:300], 'payload': payload})
        except Exception:
            pass

    def get(self, key, offset=None):
        """Newest first. offset: timedelta added to the times shown."""
        with self._lock:
            rows = [m for q in self._logs.get(key, ()) for m in q]
        rows.sort(key=lambda m: -m['id'])
        return [dict(m, ts=(m['ts'] + offset if offset else m['ts']).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]) for m in rows]

    def drop(self, key):
        with self._lock:
            self._logs.pop(key, None)
