# Account Server

Go + SQLite account backend for the remote server management client. Single static binary,
no Docker. The server only stores ciphertext: all encryption/decryption and all SSH/Firecracker
work stays in the client.

## Deploy (Ubuntu 24.04 EC2)
1. Open ports 80/443 in the security group (not 8080). Point a DNS A record at the instance.
2. `git clone` / copy this folder, then `sudo ./deploy/install.sh`
3. Edit `/etc/account-server/env` (SMTP settings), `sudo systemctl restart account-server`
4. `sudo apt install caddy`, put `deploy/Caddyfile` in `/etc/caddy/Caddyfile` (your domain), `sudo systemctl reload caddy`
5. `curl https://your-domain/healthz`

systemd restarts it after crashes and reboots. Data lives in `/var/lib/account-server/accounts.db`
(SQLite, WAL). Updates rebuild the binary only. Back up with
`sqlite3 /var/lib/account-server/accounts.db ".backup '/path/backup.db'"` (cron it, copy to S3).

## API
Success: `{"data": {...}}`. Error: `{"error": {"code": "...", "message": "..."}}`.
Protected routes need `Authorization: Bearer <session_token>`.

| Method & path | Purpose |
|---|---|
| GET /healthz | health check (DB ping) |
| GET /v1/info | name, version, api_version, registration_open (client compatibility probe) |
| POST /v1/auth/register/start `{email}` | send OTP -> `challenge_id` |
| POST /v1/auth/register/verify `{challenge_id, otp}` | -> `registration_token` (15 min) |
| POST /v1/auth/register/complete `{registration_token, password, password_confirm, vault}` | create account |
| POST /v1/auth/login `{email, password}` | verify password, send OTP -> `challenge_id` |
| POST /v1/auth/login/verify `{challenge_id, otp, device_name}` | -> `session_token`, `expires_at`, `vault` |
| GET /v1/auth/session | validate token |
| POST /v1/auth/logout / logout-all | revoke this / all sessions |
| GET /v1/sessions, DELETE /v1/sessions/{id} | list / revoke devices |
| GET /v1/vault | fetch wrapped vault key + KDF data |
| POST /v1/account/password `{current_password, new_password, vault}` | change password + vault atomically; other devices signed out |
| GET /v1/servers | `[{id, name}]` only |
| GET /v1/servers/{id} | full details + encrypted credential |
| POST /v1/servers, PUT /v1/servers/{id}, DELETE /v1/servers/{id} | add / replace / delete |

`vault` = `{encrypted_vault_key, salt, nonce, kdf?, version?, meta?}` and server `credential` =
`{ciphertext, nonce, meta?}`; all binary fields base64 (or hex). Server entry =
`{name, host, port, username, auth_method: "password"|"key", credential, host_fingerprint}`.
Plaintext-looking credentials (e.g. a PEM key) are rejected.
Rename fields in `auth.go` / `servers.go` if your client uses different names; unknown JSON fields are ignored.

## Security summary
- Passwords: Argon2id (64 MiB, t=3), concurrency-capped. Sessions: 256-bit random tokens, only SHA-256 stored; absolute + idle expiry; revocable.
- OTP: 6 digits, HMAC'd with SECRET_KEY, 10 min expiry, 5 attempts, single use; per-IP/per-email limits plus DB-backed send caps.
- No account enumeration on register/login responses. Logs contain method/path/status only (no bodies, tokens, OTPs, emails).
- Production refuses to start without HTTPS (own TLS or `TRUST_PROXY` behind Caddy) and refuses `EMAIL_DRIVER=log`.
- Rate limiter is in-memory (resets on restart); fine for a single instance.
- Dev run: `ACCOUNT_ENV=development EMAIL_DRIVER=log SECRET_KEY=$(openssl rand -hex 32) DATA_DIR=./data go run .` (OTPs are printed to the log).

**Zero-knowledge caveat:** the server receives the login password. If the client derives its vault-wrapping
key from that same password, a malicious server operator could derive it too (self-hosters trust themselves,
but the "official" server is a different story). Preferably the client sends an *auth secret* derived with a
different salt/KDF context than the vault-wrapping key; the server treats the `password` field as opaque, so
no server change is needed.
