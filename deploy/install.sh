#!/usr/bin/env bash
# Installs or updates the account server on this Ubuntu/Debian EC2 instance.
# Run from the project folder:   sudo ./deploy/install.sh
# First run asks for the public URL and the RDS details; later runs just update the code.
set -euo pipefail

APP_USER=fcaccounts
APP_DIR=/opt/fc-account-server
ENV_DIR=/etc/fc-account-server
ENV_FILE="$ENV_DIR/env"
CA_FILE=/etc/ssl/rds-global-bundle.pem
SRC="$(cd "$(dirname "$0")/.." && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

# ---- 1. Node.js 22 -----------------------------------------------------------
if ! command -v node >/dev/null || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 22 ]; then
  say "Installing Node.js 22"
  apt-get update -y
  apt-get install -y curl ca-certificates gnupg rsync openssl
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
else
  apt-get install -y rsync openssl curl >/dev/null
fi

# ---- 2. service user and code -------------------------------------------------
id "$APP_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"

say "Copying the application to $APP_DIR"
mkdir -p "$APP_DIR"
rsync -a --delete --exclude node_modules --exclude dist --exclude .git --exclude .env --exclude deploy "$SRC"/ "$APP_DIR"/
cd "$APP_DIR"
if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi
npm run build
npm prune --omit=dev --no-audit --no-fund
chown -R root:root "$APP_DIR"
chmod -R go-w "$APP_DIR"

# ---- 3. RDS certificate bundle (to verify the database connection) ------------
if [ ! -s "$CA_FILE" ]; then
  say "Downloading the Amazon RDS CA bundle"
  curl -fsSL -o "$CA_FILE" https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
  chmod 644 "$CA_FILE"
fi

# ---- 4. configuration (created once; never overwritten) -----------------------
if [ ! -f "$ENV_FILE" ]; then
  say "First-time configuration"
  ask() { # ask VAR "prompt" [default]
    local var=$1 prompt=$2 def=${3:-} val
    val="${!var:-}"
    if [ -z "$val" ]; then
      read -r -p "$prompt${def:+ [$def]}: " val
      val=${val:-$def}
    fi
    [ -n "$val" ] || { echo "$var is required." >&2; exit 1; }
    printf -v "$var" '%s' "$val"
  }
  ask PUBLIC_URL "Public URL clients will use (the load balancer's name), e.g. https://accounts.example.com"
  ask DB_HOST "RDS endpoint (host name)"
  ask DB_NAME "Database name" accounts
  ask DB_USER "Database user"
  if [ -z "${DB_PASSWORD:-}" ]; then
    read -r -s -p "Database password: " DB_PASSWORD; echo
  fi
  [ -n "$DB_PASSWORD" ] || { echo "DB_PASSWORD is required." >&2; exit 1; }

  esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }   # systemd double-quoted value
  mkdir -p "$ENV_DIR"
  umask 077
  cat > "$ENV_FILE" <<EOF
PORT=3000
BETTER_AUTH_URL="$(esc "${PUBLIC_URL%/}")"
BETTER_AUTH_SECRET="$(openssl rand -base64 48 | tr -d '\n')"
DB_HOST="$(esc "$DB_HOST")"
DB_PORT=5432
DB_NAME="$(esc "$DB_NAME")"
DB_USER="$(esc "$DB_USER")"
DB_PASSWORD="$(esc "$DB_PASSWORD")"
DATABASE_SSL=verify-full
DATABASE_SSL_CA_PATH=$CA_FILE
TRUST_PROXY=true
ALLOW_SIGNUP=true
EOF
  chmod 600 "$ENV_FILE"
  echo "Wrote $ENV_FILE (readable by root only)."
fi

# ---- 5. service ----------------------------------------------------------------
say "Installing the systemd service"
install -m 644 "$SRC/deploy/fc-account-server.service" /etc/systemd/system/fc-account-server.service
systemctl daemon-reload
systemctl enable fc-account-server >/dev/null
systemctl restart fc-account-server

say "Waiting for the server to answer"
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:3000/healthz >/dev/null 2>&1; then
    echo "Up: $(curl -fsS http://127.0.0.1:3000/healthz)"
    echo "Database check: $(curl -sS http://127.0.0.1:3000/readyz || true)"
    echo
    echo "Next: register this instance in the load balancer's target group (port 3000)."
    exit 0
  fi
  sleep 1
done
echo "The server did not become healthy. Last log lines:" >&2
journalctl -u fc-account-server -n 40 --no-pager >&2
exit 1
