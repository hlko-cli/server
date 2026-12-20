# fc-account-server

A small account server for **fc-launcher**. It runs as one Node.js process on an EC2 instance, behind an Application Load Balancer, with PostgreSQL on Amazon RDS. No Docker.

- **Accounts:** [Better Auth](https://www.better-auth.com) with a unique **username**, a **password** (10+ characters) and a mandatory **TOTP authenticator code** (plus backup codes). No email.
- **Storage:** two app tables, the user's *wrapped* vault key and their saved SSH servers. The client encrypts everything sensitive first, so the server only holds ciphertext.
- **Light:** one process (about 150 MB of RAM), no Docker, no queue, no cache. A `t4g.small` or `t3.small` is plenty.

```
fc-launcher ──HTTPS──▶ ALB (ACM certificate) ──HTTP :3000──▶ EC2 (systemd, Node 22) ──TLS──▶ RDS PostgreSQL
```

## Set it up on AWS

Use one region and one VPC for everything. Create the security groups first.

1. **Security groups**
   - `fc-alb`: inbound 80 and 443 from anywhere.
   - `fc-app`: inbound **3000 from `fc-alb`** and 22 from your IP (or use SSM instead of SSH).
   - `fc-db`: inbound **5432 from `fc-app`**.
2. **RDS:** PostgreSQL 16, `db.t4g.micro`, storage encrypted, **Public access: No**, security group `fc-db`, initial database name `accounts`, automated backups on. Note the endpoint, user and password. Avoid `/`, `@`, spaces and `"` in the password (RDS forbids them anyway).
3. **EC2:** Ubuntu 24.04, `t4g.small` (or `t3.small`), in a subnet of the same VPC, security group `fc-app`. Give it 2 to 4 GB more disk than the default if you like; the app itself is tiny.
4. **Certificate (ACM):** request a public certificate for your domain (for example `accounts.example.com`) in the same region and validate it by DNS.
5. **Load balancer:** an internet-facing Application Load Balancer in two public subnets, security group `fc-alb`.
   - Target group: type *Instances*, protocol HTTP, port **3000**, health check path **`/healthz`** (success code 200). Register the EC2 instance.
   - Listener **443** (HTTPS) with the ACM certificate, forwarding to that target group.
   - Listener **80** redirecting to HTTPS (301).
6. **DNS:** a Route 53 (or any DNS) record `accounts.example.com` pointing to the load balancer (Route 53: an *alias A* record).

## Install the app on the instance

Copy this folder to the instance (`scp -r fc-account-server ubuntu@<ip>:` or `git clone`), then:

```sh
cd fc-account-server
sudo ./deploy/install.sh
```

The script installs Node 22, builds the app, installs a hardened systemd service, downloads the RDS certificate bundle and asks for: the public URL (`https://accounts.example.com`), the RDS endpoint, database name, user and password. It writes `/etc/fc-account-server/env` (root-only, with a generated auth secret) and starts the service. The first start creates the database tables.

Check it:

```sh
curl http://127.0.0.1:3000/readyz      # on the instance: {"status":"ready"}
curl https://accounts.example.com/readyz
```

If the target group shows the instance as healthy, you are done. Point the launcher at it: `fc-launcher --official-url https://accounts.example.com`.

## Operate it

```sh
sudo systemctl status fc-account-server
sudo journalctl -u fc-account-server -f          # logs (JSON lines)
sudo systemctl restart fc-account-server
sudo nano /etc/fc-account-server/env             # change settings, then restart
sudo ./deploy/install.sh                         # update: copy the new code over, run again (keeps your env file)
```

- **Close registration:** set `ALLOW_SIGNUP=false` in the env file and restart.
- **More capacity or redundancy:** launch a second instance the same way and register it in the target group. The app is stateless, and rate limits and sessions live in the database.
- **Backups:** RDS automated backups. The vault and server tables are in them.
- **Don't change `BETTER_AUTH_SECRET`:** doing so signs everyone out and makes stored TOTP secrets unreadable.
- First install on a 1 GB instance can be slow while it builds. A `small` size avoids that.

## API (what fc-launcher calls)

| Endpoint | Purpose |
|---|---|
| `POST /api/auth/sign-up/email`, `/is-username-available`, `/sign-in/username`, `/sign-out`, `/change-password` | accounts and sessions (Better Auth) |
| `POST /api/auth/two-factor/enable`, `/verify-totp`, `/verify-backup-code` | authenticator setup and login code |
| `GET/PUT /api/vault` | the wrapped vault key `{ "wrapped": {...} }`; 404 when none |
| `GET /api/servers` | `{ "servers": [Record] }` |
| `PUT /api/servers/:id` | upsert a record (`id` must match the URL) |
| `DELETE /api/servers/:id` | delete, 204 |
| `GET /healthz`, `GET /readyz` | liveness (no database) and readiness (database ping) |

`/api/vault` and `/api/servers` need a session whose authenticator setup is finished (otherwise 401/403). Errors are `{ "message": "..." }`.

## Configuration (`/etc/fc-account-server/env`)

| Variable | Default | Notes |
|---|---|---|
| `BETTER_AUTH_URL` | required | the public https URL |
| `BETTER_AUTH_SECRET` | required | 32+ characters, generated by the installer |
| `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_PORT` | required (or `DATABASE_URL`) | RDS connection |
| `DATABASE_SSL` | `verify-full` | the installer also sets `DATABASE_SSL_CA_PATH` to the RDS CA bundle |
| `TRUST_PROXY` | `true` | behind the ALB the client IP is the last `X-Forwarded-For` entry |
| `ALLOW_SIGNUP` | `true` | `false` closes registration |
| `TOTP_ISSUER` | `fc-launcher` | name shown in authenticator apps |
| `MAX_SERVERS_PER_USER` | `500` | |

## Security notes

- A database leak exposes only ciphertext, usernames, host names and (encrypted) TOTP secrets.
- Sign-in, TOTP, password change and sign-up have strict, database-backed rate limits. The app's own endpoints are rate limited per IP, size-capped and validated.
- The service runs as an unprivileged user with systemd sandboxing; the database is private and reachable only from the app's security group; the instance accepts app traffic only from the load balancer.
- No account recovery: a lost password means the vault cannot be decrypted.
- Not included: AWS WAF, multi-region failover, an account deletion endpoint.

## Develop locally

```sh
npm install
# any Postgres 14+; see .env.example
npm run dev
npm run typecheck && npm test
```

## Layout

```
src/index.ts        startup, migrations, graceful shutdown
src/app.ts          middleware, routes, error handling
src/auth.ts         Better Auth setup (username + TOTP)
src/config.ts       environment validation
src/migrations.ts   app tables
src/routes/         health, vault, servers
src/repositories/   SQL
src/middleware/     request context, auth guard, rate limit
deploy/             install.sh and the systemd unit
```
