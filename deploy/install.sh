#!/usr/bin/env bash
# Install or update on Ubuntu 24.04 (needs Go >= 1.22). Run from the repo: sudo ./deploy/install.sh
# Updating = git pull + rerun this script. The database in /var/lib/account-server is never touched.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"

if ! command -v go >/dev/null; then apt-get update && apt-get install -y golang-go; fi
go version | grep -Eq 'go1\.(2[2-9]|[3-9][0-9])' || { echo "Go >= 1.22 required (try: snap install go --classic)"; exit 1; }

id accountsrv >/dev/null 2>&1 || useradd --system --home /var/lib/account-server --shell /usr/sbin/nologin accountsrv

cd "$SRC"
go mod tidy
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /usr/local/bin/account-server .

install -d -m 750 -o root -g accountsrv /etc/account-server
if [ ! -f /etc/account-server/env ]; then
  sed "s|CHANGE_ME_SECRET|$(openssl rand -hex 32)|" deploy/env.example > /etc/account-server/env
  chown root:accountsrv /etc/account-server/env; chmod 640 /etc/account-server/env
  echo ">> Back up SECRET_KEY in /etc/account-server/env: it encrypts every user's TOTP secret. Losing it locks everyone out."
fi

install -m 644 deploy/account-server.service /etc/systemd/system/account-server.service
systemctl daemon-reload
systemctl enable account-server
systemctl restart account-server
sleep 1
curl -fsS http://127.0.0.1:8080/healthz && echo
echo ">> HTTPS: apt install caddy, copy deploy/Caddyfile to /etc/caddy/Caddyfile (edit the domain), systemctl reload caddy"
