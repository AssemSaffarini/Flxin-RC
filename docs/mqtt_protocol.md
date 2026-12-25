# MQTT link between DL101 loggers and Flxin RC (protocol v1)

Implemented by `mqtt_link.py` here and `rc_mqtt_link.py` in Flxin-Datalogger-DL101. Change both together.

```
Logger --wss://mqtt.<domain>:443/mqtt--> Cloudflare <--tunnel-- cloudflared -> Mosquitto (RC PC) <-> Flxin RC
```

**Connection:** MQTT v5 over WebSockets with TLS, path `/mqtt`, keepalive 30 s, clean start, session expiry 0
(the broker never queues anything for a logger that is offline). Username and client id = gateway id;
the broker forces the client id to the username. Each logger has its own password and can only publish to
`flxin/v1/<own id>/up/#` and read `flxin/v1/<own id>/down/#` and `flxin/v1/rc/time`.

**Payload:** JSON, UTF-8. Times (`ts`, `value_ts`) are UTC epoch milliseconds. No value = `null`, never NaN.
Booleans are 0/1.

## Logger -> RC, `flxin/v1/<gateway_id>/up/...`

| Topic | QoS | Retained | Payload |
|---|---|---|---|
| `status` | 1 | yes, also the Last Will | `{"online": true, "ts": 0}`; the Will is `{"online": false}` |
| `meta` | 1 | yes | `{"gateway_name", "app_version", "heartbeat_s", "points": [{"point_id", "point_name", "device_id", "device_name", "device_type", "register_type", "address", "data_type", "writable"}]}` on connect and when the configuration changes |
| `values` | 1 | no | `{"sid": "<random per logger start>", "seq": 1, "ts": 0, "full": false, "values": [[point_id, value, value_ts], ...]}` |
| `hb` | 0 | no | `{"ts": 0, "points": 0, "status": "OK"}` every `heartbeat_s` |
| `ack` | 1 | no | `{"id", "point_id", "ok": true, "value": 40.0, "value_ts": 0, "message": "OK"}`; `value` is the read-back |

`values` carries changed values at once; a full set follows every connect, every 60 s and every `snapshot`
command, split into messages of at most 500 points. `seq` counts up over every `values` message. Within one
`sid`, RC ignores a `seq` it has already passed (a resend after a reconnect) and asks for a snapshot on a gap.

## RC -> logger

| Topic | QoS | Payload |
|---|---|---|
| `flxin/v1/<gateway_id>/down/write` | 1, message expiry 10 s | `{"id": "<uuid>", "point_id": 1, "value": 40.0, "ts": 0, "ttl_ms": 10000}` |
| `flxin/v1/<gateway_id>/down/cmd` | 1 | `{"cmd": "snapshot"}` |
| `flxin/v1/rc/time` | 0 | `{"ts": 0}` every 5 s and when a logger comes online |

Nothing to a logger is retained.

## Writes

- The logger judges the age of a write with `rc/time` and its own monotonic clock, so a wrong logger clock does
  not matter. Older than `ttl_ms`: refused, never applied. No `rc/time` yet: refused.
- A write id that was already handled is not applied again; the same ack is sent again.
- RC never resends a write. No ack within 15 s: `FAILED: no answer from the logger (the value may have been written)`.
- One pending write per point.

## Online

Online = `status.online` and a live (not retained) message within 3 x `heartbeat_s` + 5 s, by arrival time on the RC.
