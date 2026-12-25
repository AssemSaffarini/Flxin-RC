#!/usr/bin/env bash
# Flxin RC - install directly on a Linux PC (Ubuntu / Debian), as a systemd service.
#
#   sudo ./install.sh            install or update (run it again to update; settings are kept)
#
# Installs:
#   /opt/flxin-rc                the application, with its own Python environment
#   /var/lib/flxin-rc            settings, users, event log, Modbus address map (kept on update)
#   /etc/flxin-rc/flxin-rc.env   service settings (ports, built-in database)
#   PostgreSQL                   the built-in database: database flxinrc, user flxinrc, password flxinrc
#                                (change the password in Flxin RC: Database page)
#   cloudflared                  for Remote Access
#   flxin-rc.service             runs as root: it changes the network adapters and opens port 502
#
# Options (environment variables):
#   RC_WEB_PORT=80               web page port (default 80)
#   RC_SKIP_POSTGRES=1           do not install the built-in PostgreSQL
#   RC_DB_LISTEN=local           PostgreSQL only for this PC (default: reachable from the network, for loggers)
set -euo pipefail

APP_DIR=/opt/flxin-rc
DATA_DIR=/var/lib/flxin-rc
ENV_DIR=/etc/flxin-rc
ENV_FILE=$ENV_DIR/flxin-rc.env
UNIT=/etc/systemd/system/flxin-rc.service
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_PORT="${RC_WEB_PORT:-80}"

[ "$(id -u)" = 0 ] || { echo "Run as root: sudo $0"; exit 1; }
command -v apt-get >/dev/null || { echo "This installer needs apt (Ubuntu or Debian)."; exit 1; }
say() { echo; echo "==> $*"; }

say "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv python3-pip curl ca-certificates iproute2 tzdata rsync
if [ "${RC_SKIP_POSTGRES:-0}" != 1 ]; then
    apt-get install -y -q postgresql
fi
# MQTT broker: Flxin RC runs its own mosquitto process, so the system service is not needed
if ! dpkg -s mosquitto >/dev/null 2>&1; then
    apt-get install -y -q mosquitto
    systemctl disable --now mosquitto || true
elif systemctl is-active --quiet mosquitto; then
    echo "NOTE: a mosquitto service already runs on this PC. If it uses port 1883 or 9001, the MQTT connection of"
    echo "      Flxin RC cannot start. If you do not need it: systemctl disable --now mosquitto"
fi

say "Copying the application to $APP_DIR"
mkdir -p "$APP_DIR" "$DATA_DIR" "$ENV_DIR"
rsync -a --delete --exclude '.git' --exclude 'instance' --exclude '.env' --exclude '__pycache__' \
      --exclude 'venv' "$SRC_DIR"/ "$APP_DIR"/
chmod 700 "$DATA_DIR"

say "Python environment"
[ -x "$APP_DIR/venv/bin/python" ] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"

say "cloudflared (Remote Access)"
if ! command -v cloudflared >/dev/null; then
    case "$(uname -m)" in
        x86_64|amd64) CF_ARCH=amd64 ;; aarch64|arm64) CF_ARCH=arm64 ;; armv7l|armhf) CF_ARCH=arm ;; i?86) CF_ARCH=386 ;;
        *) CF_ARCH= ;;
    esac
    if [ -n "$CF_ARCH" ]; then
        curl -fsSL -o /usr/local/bin/cloudflared \
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$CF_ARCH" \
            && chmod 755 /usr/local/bin/cloudflared || echo "cloudflared download failed; Remote Access can install it later"
    fi
fi

DB_ENV=""
if [ "${RC_SKIP_POSTGRES:-0}" != 1 ]; then
    say "Built-in PostgreSQL"
    systemctl enable --now postgresql
    for i in $(seq 1 30); do sudo -u postgres psql -qAtc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
    if [ "$(sudo -u postgres psql -qAtc "select 1 from pg_roles where rolname='flxinrc'")" != 1 ]; then
        sudo -u postgres psql -qc "create role flxinrc login password 'flxinrc'"
    fi
    if [ "$(sudo -u postgres psql -qAtc "select 1 from pg_database where datname='flxinrc'")" != 1 ]; then
        sudo -u postgres psql -qc "create database flxinrc owner flxinrc"
    fi
    if [ "${RC_DB_LISTEN:-all}" != local ]; then
        # loggers on the network (or through the Cloudflare tunnel) connect with a password
        PG_CONF="$(sudo -u postgres psql -qAtc 'show config_file')"
        PG_HBA="$(sudo -u postgres psql -qAtc 'show hba_file')"
        if ! grep -q "^listen_addresses *= *'\*'" "$PG_CONF"; then
            echo "listen_addresses = '*'          # Flxin RC: loggers connect over the network" >> "$PG_CONF"
        fi
        if ! grep -q "flxin-rc" "$PG_HBA"; then
            {
                echo "# flxin-rc: loggers connect with the database password"
                echo "host    all    all    0.0.0.0/0    scram-sha-256"
                echo "host    all    all    ::/0         scram-sha-256"
            } >> "$PG_HBA"
        fi
        systemctl restart postgresql
    fi
    DB_ENV="RC_BUILTIN_DB_HOST=127.0.0.1
RC_BUILTIN_DB_PORT=5432
RC_BUILTIN_DB_NAME=flxinrc
RC_BUILTIN_DB_USER=flxinrc
RC_BUILTIN_DB_PASSWORD=flxinrc
RC_BUILTIN_DB_PUBLIC_PORT=5432"
fi

say "Service settings ($ENV_FILE)"
if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" <<ENV
# Flxin RC service settings. Values saved from the web page win over these.
RC_INSTANCE_DIR=$DATA_DIR
RC_WEB_PORT=$WEB_PORT
RC_MODBUS_PORT=502
RC_CLOUDFLARED=/usr/local/bin/cloudflared
$DB_ENV
ENV
    chmod 600 "$ENV_FILE"
else
    echo "kept (delete it and run again to recreate)"
fi

say "systemd service"
cat > "$UNIT" <<UNIT
[Unit]
Description=Flxin RC (web GUI, OPC UA and Modbus TCP servers)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/venv/bin/python $APP_DIR/app.py
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable flxin-rc
systemctl restart flxin-rc

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
PORT_SUFFIX=""; [ "$WEB_PORT" = 80 ] || PORT_SUFFIX=":$WEB_PORT"
say "Done"
echo "Open http://${IP:-<this PC>}$PORT_SUFFIX  (first login: admin / admin, you are asked to change it)"
echo "Service:  systemctl status flxin-rc    Log:  journalctl -u flxin-rc -f"
