# Flxin RC (Flxin Remote Connect)

Central PC software for Flxin DL101 loggers that have no fixed IP or VPN. Every logger
connects out, sends its live values and picks up write requests. There are two ways, and one is active
at a time (*Settings > Logger Connection*): a shared PostgreSQL **database** (default), or **MQTT** through
the Cloudflare Tunnel. Flxin RC gives:

- a web GUI: live loggers, last sent / received times, point values, writes, event log;
- database connection management (host, port, database, username, password or full connection string);
- an OPC UA server and a Modbus TCP server, so SCADA/BMS systems can read every logger's values
  and write to the loggers' devices;
- on a Linux PC: a Network page to set the PC's network adapters.

## How it fits together

```
 DL101 logger --(Cloud Sync, every heartbeat)--> PostgreSQL <-- Flxin RC --> OPC UA clients
                                                              |-> Modbus TCP clients
                                                              \-> Web GUI (browser)
```

Tables (built from *Settings > Database > Build tables*; the loggers use the same definitions):

| Table | Written by | Purpose |
|---|---|---|
| `gateways` | Flxin RC | Loggers allowed to sync. A logger that is not listed refuses to sync. |
| `live_points` | both | One row per point per logger. The logger publishes `value`; Flxin RC sets `value` **and** `rc_write = 1` in one statement to request a write. |
| `gateway_heartbeats` | logger | `last_seen`, heartbeat interval, point count. |

A write: Flxin RC (GUI or OPC) sets `value = X, rc_write = 1`. At its next heartbeat the logger
reads the row first, writes X to the device, reads it back, then sets `rc_write = 0`,
`value` = read-back and `write_status` = `OK ...` or `FAILED: reason`. While `rc_write = 1` the
logger never overwrites the row.

## Logger connection over MQTT

```
 DL101 logger --(wss, port 443)--> Cloudflare --tunnel--> mosquitto (run by Flxin RC) <-> Flxin RC
```

Changes and writes are sent at once instead of at every heartbeat, and no database is needed for live values.
The OPC UA node ids and Modbus addresses are the same as in database mode.

1. *Settings > Remote Access*: turn on **Also publish MQTT for loggers**, choose the subdomain (e.g. `mqtt`), Connect.
   With a tunnel token, add the route `mqtt.yourdomain.com` -> `http://127.0.0.1:9001` in Cloudflare yourself.
2. *Settings > Logger Connection*: change to **MQTT**. Registered loggers can be copied over.
3. Press **Create password** for each logger and enter the address and password on the logger's
   *Flxin RC Connection* page. The password is shown once. **Revoke** disconnects a logger at once.

Good to know:

- Until a logger is changed too, its points keep the last value and show the logger as offline.
- A logger can only send its own data and read its own commands. The broker listens on 127.0.0.1 only, unless the local network is allowed.
- A write that is older than 10 seconds when it arrives is refused by the logger, and Flxin RC never repeats a write.
- The MQTT address must not be behind a Cloudflare Access login. If loggers cannot connect although the address
  is right, check that Cloudflare Bot Fight Mode is off.
- The broker is part of Flxin RC (nothing to install or run separately). Its settings are on the *Logger Connection* page.
- Loggers on the same network as Flxin RC can connect without Cloudflare: turn on **Allow loggers on this network**, then
  use the PC's IP address, port 9002 and TLS off on the logger. This traffic is not encrypted. In Docker the port is
  `MQTT_PORT` in `.env`.
- **Messages** on the *Logger Connection* page shows the latest messages received from and sent to a logger, for MQTT and for
  the database. The logger has the same popup on its *Flxin RC Connection* page. Kept in memory only.
- Message format: [docs/mqtt_protocol.md](docs/mqtt_protocol.md).

## Install on a Linux PC (recommended for a dedicated PC)

Flxin RC runs directly on the PC as a systemd service, with the built-in PostgreSQL next to it.
This is the install that can change the PC's network adapters (Network page) and serve Modbus on port 502.
Ubuntu or Debian:

```bash
git clone <this repository> flxin-rc && cd flxin-rc
sudo ./install.sh                # run again later to update; settings are kept
```

- Web GUI: `http://<pc>` (port 80; `sudo RC_WEB_PORT=8080 ./install.sh` for another port), first login **admin / admin**
- OPC UA: `opc.tcp://<pc>:4840/flxinrc`, Modbus TCP: `<pc>:502`
- Built-in PostgreSQL: `<pc>:5432`, database / user / password **flxinrc / flxinrc / flxinrc**, reachable from
  the network for the loggers (`RC_DB_LISTEN=local` keeps it to this PC). Change the password on the Database page.
- Files: application `/opt/flxin-rc`, settings and data `/var/lib/flxin-rc`, service settings `/etc/flxin-rc/flxin-rc.env`.
- `systemctl status flxin-rc`, `journalctl -u flxin-rc -f`

### Network page

Lists the PC's network adapters (cable state, speed, address, gateway, DNS, DHCP or static) and sets an
adapter to DHCP or a static address. It uses what the PC already uses: NetworkManager (`nmcli`), or
netplan on Ubuntu Server (writes `/etc/netplan/90-flxin-rc.yaml`; the adapter is taken out of the
other netplan files, with a backup in `/var/lib/flxin-rc/netplan-backup`). Wi-Fi can be re-addressed
with NetworkManager once it is connected; the 4G adapter is shown but not changed.

After **Apply** there are 120 seconds to open Flxin RC (at the new address if it changed) and click
**Keep**; otherwise the previous settings come back on their own, so a typing mistake cannot lock you
out of a PC without a screen. The page is not available in the Docker install.

## Run with Docker (PostgreSQL included)

```powershell
cd Flxin-RC
copy .env.example .env      # optional: ports, OPC login, TZ, database name/user
docker compose up -d --build
```

- Web GUI: `http://<pc>:8080` (first login **admin / admin**)
- OPC UA: `opc.tcp://<pc>:<OPC_PORT>/flxinrc` (OPC login from `OPC_USERNAME` / `OPC_PASSWORD`)
- Modbus TCP: `<pc>:MODBUS_PORT` (502; inside the container it listens on 5020)
- Built-in PostgreSQL: `<pc>:POSTGRES_PORT` (5432), database / user / password **flxinrc / flxinrc / flxinrc**
  unless `.env` says otherwise. A fresh install uses it straight away (Database page → Built-in database);
  **Other database** connects Flxin RC to any other PostgreSQL instead. Change the password from the
  Database page (it runs `ALTER ROLE` and stores it); the `.env` password only applies when the
  database is created the first time.

The values in `.env` are the starting settings; settings saved later in the GUI are kept in the
`rc_data` volume and win. Data lives in the `pgdata` and `rc_data` volumes
(`docker compose down` keeps them, `docker compose down -v` deletes them).
Set `TZ` to the loggers' time zone. If port 4840 is already used on the PC (for example by the
OPC Foundation Local Discovery Server), set `OPC_PORT=4841`.

On loggers in the same network, use the PC's address with port 5432 and the built-in database user.
Loggers elsewhere: publish the database on the Remote Access page (for example `db.yourdomain.com`;
needs a changed password), then on the logger tick **Connect through Cloudflare Tunnel** in SQL
Integration and enter that address as the server. The logger runs `cloudflared access tcp` for it.

## Install and run without Docker (Windows PC)

```powershell
cd Flxin-RC
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

- Web GUI: `http://<pc>:8080` - first login **admin / admin** (you are asked to change it).
- OPC UA: `opc.tcp://<pc>:4840/flxinrc`, Modbus TCP: `<pc>:502`

Settings, the user database and the event log are stored in `instance/` (not in git).

## First setup

1. **Database**: create an empty PostgreSQL database (e.g. `flxin_rc`) and a user, then enter them
   under *Settings > Database*, press *Test connection*, save, then press *Build tables*.
   A popup shows each step. Building only adds missing tables and columns; it never deletes data.
2. **Loggers**: on each logger open *SQL Integration*: select PostgreSQL, enter the connection,
   enable it, then enable *Cloud Sync* and set the heartbeat. Copy the logger's **Gateway ID**.
3. In Flxin RC press **Register logger** and paste the Gateway ID. The logger appears online at
   its next heartbeat.
4. To write registers, the logger must have *Admin > Maintenance > Allow register writes* on and the
   data point must be marked *Writable*.
5. **OPC UA**: under *Settings > OPC UA Server* set a username and password (anonymous clients are
   read-only), then connect your client.

## Remote Access (web GUI through Cloudflare)

**Settings → Remote Access** (admins) publishes the web GUI at your own address, e.g.
`https://rc.yourdomain.com`, through a Cloudflare Tunnel. No port forwarding or fixed IP is needed.

- **API token mode**: paste a Cloudflare API token (a Zone policy with DNS: Edit and Zone: Read, and an
  Account policy with Cloudflare Tunnel: Edit and Access: Apps and Policies: Edit), the subdomain and the
  domain, then Connect. Flxin RC creates the tunnel, its route to `http://localhost:8080`, the DNS
  record and, optionally, a Cloudflare Access email login.
- **Tunnel token mode**: create the tunnel in the dashboard (Networking → Tunnels) and paste its token.
- `cloudflared` is included in the Docker image. Flxin RC runs it itself, restarts it if it stops and
  starts it again with the container. Settings are kept in `rc_config.json` on the `/data` volume.
- Optionally the built-in database is published too, on its own subdomain (a TCP route to
  `postgres:5432`, no Access login on it; the database password protects it). Publishing is refused
  while the password is still the default.
- Optionally MQTT for the loggers is published on its own subdomain (see *Logger connection over MQTT*).
- OPC UA clients still connect to the PC directly.

The same feature exists on each Flxin DL101 logger (Remote Access page), so loggers and Flxin RC can
share one domain: e.g. `rc.flxin.com` and `dl101-01.flxin.com`.

## Cloudflare (database for the loggers)

A Cloudflare Tunnel does not expose a raw TCP port to the internet by itself:

- On the PC: run a tunnel with a TCP ingress for PostgreSQL, e.g. hostname `db.example.com` to
  `tcp://localhost:5432`.
- On every logger: run `cloudflared access tcp --hostname db.example.com --url 127.0.0.1:5432` as a
  service, and use `127.0.0.1:5432` as the server in the logger's SQL Integration.

Use a dedicated PostgreSQL user for the loggers with rights only on these three tables.

## Users and roles

| Role | Can |
|---|---|
| viewer | see loggers, values and the event log |
| operator | viewer + write values |
| admin | everything, including settings, loggers and users |

## OPC UA address space

```
Objects / FlxinRC
  DatabaseConnected                      ns=2;s=rc.DatabaseConnected
  <Logger name>                          ns=2;s=<gateway id>
    GatewayId, Online, LastSeen, Points  ns=2;s=<gateway id>.Online ...
    <Device name>
      <point name>_<point id>
        Value        read-only            ns=2;s=<gateway id>.<point id>.Value
        Timestamp    read-only            ns=2;s=<gateway id>.<point id>.Timestamp
        Setpoint     writable points      ns=2;s=<gateway id>.<point id>.Setpoint
        WriteStatus  writable points      ns=2;s=<gateway id>.<point id>.WriteStatus
```

The logger page shows each point's OPC address. Setpoint writes are checked at once
(`BadNotWritable`, `BadOutOfRange`, `BadNoCommunication` when the logger is offline,
`BadUserAccessDenied` for anonymous clients); accepted values are applied by the logger at its
next heartbeat and reported in `WriteStatus`. The OPC endpoint uses no message encryption, so
keep it on a trusted network.

## Modbus TCP server

The same points as the OPC server, on port 502 (any unit id). Every point in `live_points` gets a
slot number `n` the first time it is seen; the slot never changes afterwards (kept in
`modbus_map.json`), so SCADA addresses stay valid when points or loggers are added or removed.
The Modbus Server page lists every point's addresses and exports them as CSV.

| Table | Address (0-based) | Content |
|---|---|---|
| Holding registers (FC03, write FC06/FC16) | `2n`, `2n+1` | value as 32-bit float (ABCD, or CDAB in the settings) |
| Input registers (FC04) | `2n`, `2n+1` | same value, read-only |
| Coils (FC01, write FC05/FC15) | `n` | boolean points only |
| Discrete inputs (FC02) | `n` | boolean points only, read-only |

Holding register 0 is 40001 in 1-based notation. An address without a point answers exception 02;
a point without a value reads NaN. Writes to writable points go through the same checks as OPC and
web writes (logger online, point writable) and reach the device at the logger's next heartbeat; a
refused write answers exception 03 and is listed in the Event Log. Write a float with one FC16 of
both registers (two FC06 writes within 5 seconds also work). Modbus TCP has no login: turn off
**Allow Modbus clients to write** or keep port 502 on a trusted network.
