# hlko-server

The account server for HLKO: **one Go binary** with an embedded SQLite database.
**One account**, created and managed only on the server itself. It stores your saved
SSH servers and their credentials **encrypted by the client**; the server can never
read a password or private key.

It speaks plain HTTP on a **local port only** (`127.0.0.1:8787`). The domain name and
HTTPS come from a **Cloudflare tunnel** (`cloudflared`) in front of it.

```
hlko client ──https──▶ Cloudflare ──tunnel──▶ cloudflared ──http──▶ 127.0.0.1:8787 hlko-server ──▶ SQLite
```

## Install

```sh
make deps && make build            # → bin/hlko-server  (pure Go, no CGO)
sudo ./bin/hlko-server --install   # copies itself to /usr/local/bin, runs as a service, starts at every boot
sudo hlko-server --login           # create the account
```

`--install` creates an unprivileged `hlko` user, `/var/lib/hlko-server` (data),
`/etc/hlko-server/hlko-server.env` (settings) and a systemd unit, then enables and starts it.
`--install --listen 127.0.0.1:9000` picks another port. Build on another machine with
`make dist` and copy `dist/hlko-server-linux-amd64` (or `-arm64`) over.

The service **keeps the port closed until an account exists**, opens it within a few
seconds after you create one, and closes it again if the account is removed.

## Commands

| Command | What it does |
|---|---|
| `hlko-server` | run the server (this is what the service runs) |
| `sudo hlko-server --install` / `--uninstall [--purge]` | add / remove the boot service |
| `sudo hlko-server --login` | local admin screen (below) |
| `hlko-server --status` | running or not, which port is open, account, log path (exit code 0 = running, 3 = not) |
| `sudo hlko-server --log [-n 200] [-f]` | show the last lines of the log; `-f` keeps following it |
| `hlko-server --version` | |

### `--login`

- **No account yet:** username (3-32 chars), password (10+), confirm, then a **QR code** to scan with
  Google Authenticator (or any TOTP app; the key is shown to type by hand if the terminal is too short)
  and 8 one-time **backup codes** (`ctrl+t` switches). The account is created only after you enter a valid code.
- **Account exists:** sign in with username, password and an authenticator code (a backup code works too). Then:
  - **Stored credentials**: name, user@host:port, auth, whether the host key is pinned, size of the encrypted secret.
  - **Change password**: re-encrypts the stored vault key so saved credentials keep working; signs out all clients.
  - **Server status**, **Remove account** (deletes everything, closes the port).
- **Forgot password** (`ctrl+r` on the sign-in screen): needs an authenticator (or backup) code, sets a new password and
  **deletes every stored credential and the vault**, because they cannot be decrypted without the old password.
  The authenticator keeps working. If you lose the authenticator and the backup codes too, stop the service,
  delete `/var/lib/hlko-server/hlko-server.db*` and create a new account.

## Cloudflare tunnel

Quick test (random `https://….trycloudflare.com` address, no account needed):

```sh
cloudflared tunnel --url http://127.0.0.1:8787
```

Your own domain: create a named tunnel in the Cloudflare dashboard (or `cloudflared tunnel create`), add a public
hostname with service `http://127.0.0.1:8787`, and run `cloudflared service install <token>` so it also starts at boot.
In the HLKO client, Add Server with `https://your-hostname`.

The server uses `CF-Connecting-IP` (only from the local tunnel process) to rate-limit failed sign-ins per visitor.
It refuses to start on a non-local address unless you set `HLKO_ALLOW_PUBLIC=1` (plain HTTP must not face the internet).

## API (what the HLKO client uses)

Sign-in follows Better Auth's shapes. There is no registration endpoint: `sign-up` and `two-factor/enable` answer 403.

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/sign-in/username` | `{username, password}` → `{"twoFactorRedirect": true}` and a short-lived `hlko_2fa` cookie |
| POST | `/api/auth/two-factor/verify-totp` | `{code}` → session cookie `hlko_session` (7 days). A code works once. |
| POST | `/api/auth/two-factor/verify-backup-code` | one-time backup code |
| POST | `/api/auth/sign-out`, `/api/auth/change-password` | |
| GET/PUT | `/api/vault` | the wrapped vault key (404 until the client creates it) |
| GET | `/api/servers` · PUT/DELETE `/api/servers/{id}` | encrypted records |
| GET | `/healthz` | `{"ok":true,"service":"hlko-server"}` |

## Security notes

- Passwords: Argon2id. TOTP: RFC 6238 (SHA-1, 6 digits, ±1 step), each code usable once. Backup codes: stored hashed, single use.
- Sessions: random 256-bit tokens, only their SHA-256 is stored; cookies are `HttpOnly; Secure; SameSite=Strict`.
- 5 failed attempts from an address lock it out for 15 minutes; 5 wrong codes end a sign-in attempt; the local `--login` allows 5 failures per run.
- Writes whose `Origin` is not this site (https and the tunnel's host) are refused. Request bodies are size-limited.
- The service runs as an unprivileged user with a read-only system and one writable directory.
- The TOTP secret is stored in the database file (mode 0600, owned by `hlko`). Protect the machine and its backups.
- The server never holds a vault key, so changing the password locally needs the current password.
- Logs go to `/var/lib/hlko-server/hlko-server.log` (rotated at 5 MB, one backup) and to journald. They never contain passwords, codes or tokens.

## Layout

```
cmd/hlko-server/     main: server, --login, --status, --log, --install
internal/config/     settings (HLKO_* environment, flags)
internal/store/      SQLite: account, sessions, vault, servers
internal/auth/       Argon2id, TOTP, backup codes
internal/api/        HTTP API, rate limiting
internal/supervisor/ opens and closes the port as the account appears and disappears
internal/service/    systemd install/uninstall, status
internal/logx/       rotating log file, tail and follow
internal/tui/        the local --login screen
internal/vault/      envelope format shared with the client (for local password change)
```
