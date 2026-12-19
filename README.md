# fc-account-server

The account server for **fc-launcher**. It signs users in and stores their encrypted data. It never sees a plaintext SSH password, private key or vault key.

- **Accounts:** [Better Auth](https://www.better-auth.com) with a unique **username**, a **password** (10+ characters) and a mandatory **TOTP authenticator code**, with backup codes. No email is used.
- **Storage:** PostgreSQL. Two app tables: the user's *wrapped* vault key, and their saved SSH servers (credentials arrive as ciphertext from the client).
- **Stack:** Node 22, TypeScript, Hono, `pg`, `zod`. One container, stateless, so it scales horizontally.
- **AWS:** Terraform for ECS Fargate behind an HTTPS Application Load Balancer, RDS PostgreSQL in private subnets, ACM certificate, Route 53 record, Secrets Manager, CloudWatch logs.

```
fc-launcher ──HTTPS──▶ ALB (TLS 1.3/1.2, ACM cert) ──▶ ECS Fargate task(s) ──TLS──▶ RDS PostgreSQL (private)
```

## API (what fc-launcher calls)

| Endpoint | Purpose |
|---|---|
| `POST /api/auth/sign-up/email` | register (client sends `username` and a placeholder email) |
| `POST /api/auth/is-username-available` | username check |
| `POST /api/auth/two-factor/enable`, `/verify-totp`, `/verify-backup-code` | authenticator setup and login code |
| `POST /api/auth/sign-in/username`, `/sign-out`, `/change-password` | session |
| `GET/PUT /api/vault` | the wrapped vault key `{ "wrapped": {...} }`; 404 when none |
| `GET /api/servers` | `{ "servers": [Record] }` |
| `PUT /api/servers/:id` | upsert a `Record` (`id` must match the URL) |
| `DELETE /api/servers/:id` | delete, 204 |
| `GET /healthz`, `GET /readyz` | liveness (no DB) and readiness (DB ping) |

`/api/vault` and `/api/servers` require a session whose user has finished authenticator setup. Anything else gets 401/403. Errors are `{ "message": "..." }`.

## Run locally

```sh
docker compose up --build        # http://localhost:3000
# then:  fc-launcher --official-url http://localhost:3000
```

Without Docker: set the variables from `.env.example` (any Postgres 14+), then `npm install && npm run dev`.

## Deploy on AWS

You need: an AWS account and CLI login, Terraform >= 1.6, Docker, and a **domain in Route 53** (HTTPS needs a certificate, which needs a domain).

```sh
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars      # set domain_name and route53_zone_id; keep desired_count = 0
terraform init
terraform apply                                   # VPC, RDS, ALB, certificate, ECR, ECS (no tasks yet)

cd ../..
npm install                                       # once: creates package-lock.json (commit it)
./scripts/deploy.sh                               # builds, pushes to ECR, rolls the service

# set desired_count = 1 (or 2) in terraform.tfvars, then:
cd infra/terraform && terraform apply
```

Re-run `./scripts/deploy.sh` for every new version. Check `https://<domain>/readyz`. Then run the launcher with `--official-url https://<domain>`, or set it as the default in `internal/config/config.go`.

Startup runs the Better Auth and app migrations under a Postgres advisory lock, so several tasks can start at once. Logs: CloudWatch group `/ecs/<app_name>`.

Approximate monthly cost in us-east-1 with the defaults: ALB about $17, RDS db.t4g.micro about $13 plus storage, one 0.25 vCPU Fargate task about $9 (about $40 in total). Tasks run in public subnets with security groups that accept traffic only from the load balancer, so there is no NAT gateway to pay for.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `BETTER_AUTH_URL` | required | public URL; https in production |
| `BETTER_AUTH_SECRET` | required | 32+ characters; Terraform generates it into Secrets Manager |
| `DATABASE_URL` or `DB_HOST/DB_NAME/DB_USER/DB_PASSWORD` | required | AWS uses the parts (RDS-managed password) |
| `DATABASE_SSL` | `verify-full` | `disable`, `require` or `verify-full` (RDS CA is bundled in the image) |
| `TRUST_PROXY` | `true` | true behind the ALB: the client IP is the last `X-Forwarded-For` entry |
| `ALLOW_SIGNUP` | `true` | `false` closes registration (Terraform `allow_signup`) |
| `TOTP_ISSUER` | `fc-launcher` | name shown in authenticator apps |
| `MAX_SERVERS_PER_USER` | `500` | |

## Security notes

- Credentials and the vault key are encrypted by the client. A full database leak exposes ciphertext, usernames, hosts and TOTP secrets (Better Auth encrypts those with `BETTER_AUTH_SECRET`).
- Sign-in, TOTP, password change and sign-up have strict database-backed rate limits (shared across tasks). The app's own endpoints have a per-IP limit, 256 KiB body caps and strict input validation.
- Sessions last 7 days and live in cookies. The client keeps them in RAM only.
- Rotating `BETTER_AUTH_SECRET` signs everyone out and makes stored TOTP secrets unreadable; do not rotate it casually.
- RDS has encrypted storage, 7-day backups and deletion protection (turn it off in `terraform.tfvars` only when you mean to destroy).
- There is no account recovery: a lost password means the vault cannot be decrypted. Backup codes only replace a lost authenticator.
- Not included: AWS WAF, multi-region failover, account deletion API, email.

## Development

```sh
npm install
npm run typecheck && npm test
```

Tests cover configuration, input schemas and the rate limiter. Integration against a real Postgres and Better Auth is not automated yet.

## Layout

```
src/index.ts        startup, migrations, graceful shutdown
src/app.ts          middleware, routes, error handling
src/auth.ts         Better Auth configuration (username + TOTP)
src/config.ts       environment validation
src/migrations.ts   app tables
src/routes/         health, vault, servers
src/repositories/   SQL
src/middleware/     request context, auth guard, rate limit
infra/terraform/    AWS infrastructure
scripts/deploy.sh   build, push and roll out
```
