#!/usr/bin/env bash
# Install or update the HLKO account server directly on an Ubuntu EC2 instance.
#
#   sudo ./install.sh                  # host = <public-ip-with-dashes>.sslip.io
#   sudo ./install.sh --host hlko.example.com
#
# Run it from this directory (it contains go.mod and main.go). Re-running it
# rebuilds and restarts the service while keeping /var/lib/hlko and the
# encryption key. The server gets a Let's Encrypt certificate automatically,
# so inbound TCP 80 and 443 must be allowed in the EC2 security group.
set -euo pipefail

SERVICE_NAME="hlko-server"
SERVICE_USER="hlko"
BIN_PATH="/usr/local/bin/hlko-server"
DATA_DIR="/var/lib/hlko"
ETC_DIR="/etc/hlko"
ENV_FILE="$ETC_DIR/hlko-server.env"
HOST_FILE="$ETC_DIR/host"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
MIN_GO="1.27"

usage() {
  cat <<EOF
Usage: sudo ./install.sh [--host <hostname>]

  --host <hostname>  Public hostname for the server. Defaults to the EC2
                     public IPv4 rendered as <a-b-c-d>.sslip.io (which gets a
                     trusted Let's Encrypt certificate without buying a
                     domain). Pass your own domain if you have one pointing
                     at this instance.
EOF
}

HOST_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host)
      [ $# -ge 2 ] || { echo "--host needs a value" >&2; exit 2; }
      HOST_ARG="$2"
      shift 2
      ;;
    --host=*)
      HOST_ARG="${1#--host=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo." >&2
  exit 1
fi

if [ ! -f go.mod ] || [ ! -f main.go ]; then
  echo "Run this script from the server source directory (go.mod and main.go not found)." >&2
  exit 1
fi

if [ -r /etc/os-release ]; then
  . /etc/os-release
  if [ "${ID:-}" != "ubuntu" ]; then
    echo "Warning: this script targets Ubuntu; detected '${PRETTY_NAME:-unknown}'. Continuing anyway." >&2
  fi
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GO_ARCH="amd64" ;;
  aarch64|arm64) GO_ARCH="arm64" ;;
  *) echo "Unsupported CPU architecture: $ARCH" >&2; exit 1 ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends ca-certificates curl tar openssl

# ---- host name (sslip.io by default, or a saved / explicit custom host) ----

valid_host() {
  printf '%s' "$1" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
}

detect_public_ip() {
  local token ip
  token="$(curl -fsS --max-time 3 -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null || true)"
  if [ -n "$token" ]; then
    ip="$(curl -fsS --max-time 3 -H "X-aws-ec2-metadata-token: $token" \
      "http://169.254.169.254/latest/meta-data/public-ipv4" 2>/dev/null || true)"
  else
    ip="$(curl -fsS --max-time 3 "http://169.254.169.254/latest/meta-data/public-ipv4" 2>/dev/null || true)"
  fi
  printf '%s' "$ip"
}

HOST=""
if [ -n "$HOST_ARG" ]; then
  HOST="$HOST_ARG"
elif [ -s "$HOST_FILE" ]; then
  SAVED_HOST="$(cat "$HOST_FILE")"
  case "$SAVED_HOST" in
    *.sslip.io) : ;; # re-derive below in case the public IP changed
    *) HOST="$SAVED_HOST" ;;
  esac
fi

if [ -z "$HOST" ]; then
  PUBLIC_IP="$(detect_public_ip)"
  if ! printf '%s' "$PUBLIC_IP" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
    echo "Could not read the EC2 public IPv4 from instance metadata." >&2
    echo "Pass a hostname explicitly: sudo ./install.sh --host <hostname>" >&2
    exit 1
  fi
  HOST="$(printf '%s' "$PUBLIC_IP" | tr '.' '-').sslip.io"
fi

if ! valid_host "$HOST"; then
  echo "Invalid hostname: $HOST" >&2
  exit 1
fi

# ---- Go toolchain (1.27+) ----

go_ok() {
  command -v "$1" >/dev/null 2>&1 || return 1
  local v
  v="$("$1" env GOVERSION 2>/dev/null | sed -E 's/^go([0-9]+\.[0-9]+).*/\1/')"
  [ -n "$v" ] || return 1
  [ "$(printf '%s\n%s\n' "$v" "$MIN_GO" | sort -V | head -n1)" = "$MIN_GO" ]
}

GO_BIN=""
if [ -x /usr/local/go/bin/go ] && go_ok /usr/local/go/bin/go; then
  GO_BIN="/usr/local/go/bin/go"
elif command -v go >/dev/null 2>&1 && go_ok "$(command -v go)"; then
  GO_BIN="$(command -v go)"
else
  echo "Installing Go (>= $MIN_GO)..."
  GO_VERSION="$(curl -fsSL --max-time 20 "https://go.dev/VERSION?m=text" | head -n1 | tr -d '\r')"
  if [ -z "$GO_VERSION" ]; then
    echo "Could not determine the latest Go version from go.dev." >&2
    exit 1
  fi
  TMP_GO="$(mktemp -d)"
  curl -fsSL --retry 3 "https://go.dev/dl/${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -o "$TMP_GO/go.tar.gz"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$TMP_GO/go.tar.gz"
  rm -rf "$TMP_GO"
  GO_BIN="/usr/local/go/bin/go"
fi

echo "Building hlko-server with $("$GO_BIN" version)..."
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT
(
  cd "$(dirname "$0")"
  CGO_ENABLED=0 GOTOOLCHAIN=local "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$BUILD_DIR/hlko-server" .
)

# ---- service user, data directory and persistent encryption key ----

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
install -d -m 0755 "$ETC_DIR"

if [ ! -s "$ENV_FILE" ]; then
  ENC_KEY="$(openssl rand -hex 16)" # 32 characters, required by PocketBase
  umask 077
  cat >"$ENV_FILE" <<EOF
HLKO_DATA_DIR=$DATA_DIR
HLKO_ENCRYPTION_KEY=$ENC_KEY
EOF
  chmod 0600 "$ENV_FILE"
  umask 022
fi

printf '%s\n' "$HOST" >"$HOST_FILE"
chmod 0644 "$HOST_FILE"

# Stop the old binary before replacing it.
systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
install -m 0755 "$BUILD_DIR/hlko-server" "$BIN_PATH"

# ---- systemd unit ----

cat >"$UNIT_FILE" <<EOF
[Unit]
Description=HLKO account server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
EnvironmentFile=$ENV_FILE
ExecStart=$BIN_PATH serve $HOST --http=0.0.0.0:80 --https=0.0.0.0:443 --origins=https://$HOST
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
ReadWritePaths=$DATA_DIR
Restart=on-failure
RestartSec=3
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
EOF

# Open the local firewall if ufw is active. EC2 security groups are external.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  echo "Allowed TCP 80 and 443 in ufw."
fi

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
systemctl restart "$SERVICE_NAME"

if ! systemctl is-active --quiet "$SERVICE_NAME"; then
  echo "The service failed to start. Recent logs:" >&2
  journalctl -u "$SERVICE_NAME" -n 40 --no-pager >&2 || true
  exit 1
fi

URL="https://$HOST"
echo
echo "Waiting for $URL to answer (first-run Let's Encrypt certificate may take a few seconds)..."
READY=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 "$URL/api/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

echo
echo "HLKO account server installed."
echo "URL:          $URL"
echo "Service:      systemctl status $SERVICE_NAME"
echo "Logs:         journalctl -u $SERVICE_NAME -f"
echo "Data/backups: $DATA_DIR"
echo
if [ "$READY" -ne 1 ]; then
  echo "Note: $URL is not answering yet. Make sure the EC2 security group allows"
  echo "inbound TCP 80 and 443 (and that $HOST resolves to this instance), then"
  echo "check: journalctl -u $SERVICE_NAME -n 50 --no-pager"
  echo
fi
echo "Next steps:"
echo "  1. Open $URL in a browser and create the single account (username +"
echo "     password), then scan the QR code or enter the key in your"
echo "     authenticator app and confirm a 6-digit code."
echo "  2. In the TUI launcher choose 'Add Server', enter a name and $URL,"
echo "     then sign in with the same username, password and authenticator code."
