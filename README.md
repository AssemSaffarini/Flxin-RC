# Flxin RC (Flxin Remote Connect)

Central PC software for Flxin DL101 loggers that have no fixed IP or VPN. Every logger
connects out to one PostgreSQL database (for example through a Cloudflare Tunnel), publishes
its live values there and picks up write requests. Flxin RC sits on the same database and gives:

- a web GUI: live loggers, last sent / received times, point values, writes, event log;
- database connection management (host, port, database, username, password or full connection string);
- an OPC UA server, so SCADA/BMS systems can read every logger's values and write Modbus
  registers on the loggers through OPC.

## How it fits together

```
 DL101 logger --(Cloud Sync, every heartbeat)--> PostgreSQL <-- Flxin RC --> OPC UA clients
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

## Run with Docker (PostgreSQL included)

```powershell
cd Flxin-RC
copy .env.example .env      # then edit .env: passwords, ports, OPC login, TZ
docker compose up -d --build
```

- Web GUI: `http://<pc>:8080` (first login **admin / admin**)
- OPC UA: `opc.tcp://<pc>:<OPC_PORT>/flxinrc` (OPC login from `OPC_USERNAME` / `OPC_PASSWORD`)
- PostgreSQL: published on `POSTGRES_PORT` (5432) for the loggers; database/user/password from `.env`

The values in `.env` are the starting settings; settings saved later in the GUI are kept in the
`rc_data` volume and win. Data lives in the `pgdata` and `rc_data` volumes
(`docker compose down` keeps them, `docker compose down -v` deletes them).
Set `TZ` to the loggers' time zone. If port 4840 is already used on the PC (for example by the
OPC Foundation Local Discovery Server), set `OPC_PORT=4841`.

On the loggers, use the PC's address (or the Cloudflare forwarder) with port 5432, database
`flxin_rc` and the `POSTGRES_USER` / `POSTGRES_PASSWORD` from `.env`.

## Install and run without Docker (Windows PC)

```powershell
cd Flxin-RC
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

- Web GUI: `http://<pc>:8080` - first login **admin / admin** (you are asked to change it).
- OPC UA: `opc.tcp://<pc>:4840/flxinrc`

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
- Only the web GUI goes through this route; OPC UA clients still connect to the PC directly.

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
