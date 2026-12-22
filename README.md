# HLKO account server

A single-user Go account server for the HLKO launcher, built on
[PocketBase](https://pocketbase.io). It implements the Better Auth compatible
endpoints the launcher calls (username + password + TOTP) and the own
`/api/vault` and `/api/servers` endpoints, and serves a small browser UI for
creating the account and viewing saved servers.

Everything sensitive is encrypted by the launcher before it reaches this
server: `wrapped` is the password-wrapped vault key and `secretEnc` is the
encrypted SSH password or private key. The server stores them as opaque data.

## How it works

- **One account per server.** The first visit to the URL shows a Create Account
  form. After you confirm a TOTP code, sign-up is locked everywhere, including
  the launcher's registration endpoints.
- **Browser setup.** Creating the account shows a QR code, the manual base32
  key and one-time backup codes. Entering a 6-digit code finishes setup. Later
  sign-ins ask for the password and then the authenticator (or backup) code.
- **TUI launcher.** Add the server URL in the launcher (`Add Server`), then
  sign in with the same username, password and authenticator code. The
  launcher creates the credential vault on first login and saves SSH servers
  there.
- **Viewing data in the browser.** The dashboard lists saved SSH servers. The
  Reveal button unwraps the vault key with your password using Argon2id and
  decrypts that server's secret with AES-256-GCM, all inside the browser tab.
  The server never sees the vault key or plaintext credentials.

## Install on AWS EC2 (Ubuntu, no Docker)

Use a fresh Ubuntu 22.04 or 24.04 instance.

1. **Security group:** allow inbound TCP `22`, `80` and `443` (ports 80/443
   are needed for the Let's Encrypt certificate and HTTPS).
2. **Elastic IP (recommended):** associate an Elastic IP so the public
   address — and therefore the default hostname — stays the same across
   stop/start.
3. Copy this `server/` directory to the instance and run the installer:

```sh
sudo ./install.sh
```

By default the installer reads the instance's public IPv4 from EC2 metadata
and uses `<a-b-c-d>.sslip.io` (dots replaced by dashes) as the hostname.
sslip.io resolves that name back to the IP, so Let's Encrypt can issue a
trusted certificate without buying a domain. If you have your own domain
pointing at the instance, pass it explicitly:

```sh
sudo ./install.sh --host hlko.example.com
```

The script installs Go (if needed), builds and installs `hlko-server`, creates
the `hlko` system user and `/var/lib/hlko`, writes a persistent 32-character
`HLKO_ENCRYPTION_KEY` to `/etc/hlko/hlko-server.env`, installs and starts the
`hlko-server` systemd service with PocketBase's built-in Let's Encrypt
support, and prints the URL. It is safe to re-run to update the binary; the
data directory and encryption key are kept.

If the instance uses `ufw`, active status is detected and ports 80/443 are
opened automatically. EC2 security groups are managed outside the instance.
When the URL does not answer immediately, check:

```sh
systemctl status hlko-server
journalctl -u hlko-server -n 50 --no-pager
```

### First run

1. Open the printed URL in a browser.
2. Create the account (username + password, at least 10 characters). Keep the
   password: it is also the credential-vault password used by the launcher.
3. Scan the QR code with an authenticator app (or enter the shown key), save
   the backup codes, and enter a 6-digit code to finish.
4. In the TUI launcher choose **Add Server**, enter a name and the same URL,
   and sign in with the username, password and authenticator code.
5. Add SSH servers in the launcher. Refresh the browser dashboard to see
   them; click **Unlock** and **Reveal secret** to decrypt credentials there.

### Operations

```sh
# update after copying new source code
sudo ./install.sh --host <same host as before>

# logs
journalctl -u hlko-server -f

# back up data (SQLite database, vault, servers, certificate cache)
sudo tar -C /var/lib -czf hlko-backup.tgz hlko

# restart / stop
sudo systemctl restart hlko-server
sudo systemctl stop hlko-server

# uninstall
sudo systemctl disable --now hlko-server
sudo rm -f /etc/systemd/system/hlko-server.service /usr/local/bin/hlko-server
sudo rm -rf /etc/hlko /var/lib/hlko
```

Back up `/var/lib/hlko` and `/etc/hlko/hlko-server.env`. There is no password
or vault-key recovery for an account.

## Run locally

```sh
cd server
go run . serve --http=127.0.0.1:8090
```

Open `http://127.0.0.1:8090`. Plain HTTP is only acceptable for loopback
development; the launcher requires HTTPS for every other address. Data lives
in `$HLKO_DATA_DIR` (default `./pb_data`) — delete it if you are upgrading
from the old multi-user schema. PocketBase's admin dashboard is at `/_/` if
you create a superuser (`go run . superuser upsert admin@example.com '...'`).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `HLKO_DATA_DIR` | `./pb_data` (`/var/lib/hlko` via systemd) | PocketBase data directory (`--dir` overrides) |
| `HLKO_ENCRYPTION_KEY` | unset | 32-character key PocketBase uses to encrypt its settings table |

The installer writes both variables to `/etc/hlko/hlko-server.env`.

## Security notes

- Passwords are hashed with Argon2id (same profile as the launcher's vault).
  Failed sign-in and TOTP attempts are rate-limited in memory per client IP.
- TOTP secrets are generated server-side. QR codes are rendered server-side as
  PNG data URLs. Backup codes are returned once and stored only as SHA-256
  hashes; each code is consumed on use.
- Sessions are random 256-bit tokens stored hashed in the database and
  delivered as `HttpOnly`, `SameSite=Lax` cookies (`Secure` on HTTPS or behind
  a proxy sending `X-Forwarded-Proto: https`).
- Browser requests are same-origin only; cross-origin requests with a
  mismatched `Origin` are rejected. The browser UI is served with a strict
  Content-Security-Policy and no external resources.
- Browser decryption uses a locally bundled Argon2id WASM build
  (`hash-wasm`, MIT) and WebCrypto AES-GCM. Vault keys live only in page memory
  and are cleared on lock, sign-out or page unload.
- PocketBase's built-in collections API is locked down: the custom collections
  have no API rules, so only these endpoints and PocketBase superusers can
  read or write them.

## Tests

```sh
go vet ./...
go test -race -count=1 ./...
```
