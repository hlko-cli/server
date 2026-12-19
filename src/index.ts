import { serve } from "@hono/node-server";
import { getMigrations } from "better-auth/db";
import { createApp } from "./app.js";
import { createAuth, type Auth } from "./auth.js";
import { loadConfig } from "./config.js";
import { createPool } from "./db.js";
import { createLogger, errFields, type Logger } from "./logger.js";
import { runAppMigrations } from "./migrations.js";
import type pg from "pg";

// Arbitrary constant: serialises startup migrations across concurrently starting tasks.
const MIGRATION_LOCK_ID = 727_274_001;

async function migrate(pool: pg.Pool, auth: Auth, log: Logger): Promise<void> {
  const lock = await pool.connect();
  try {
    await lock.query("select pg_advisory_lock($1)", [MIGRATION_LOCK_ID]);
    const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(auth.options);
    if (toBeCreated.length > 0 || toBeAdded.length > 0) {
      log.info("running auth migrations", { create: toBeCreated.length, add: toBeAdded.length });
      await runMigrations();
    }
    await runAppMigrations(pool, log);
  } finally {
    await lock.query("select pg_advisory_unlock($1)", [MIGRATION_LOCK_ID]).catch(() => undefined);
    lock.release();
  }
}

async function main(): Promise<void> {
  const cfg = loadConfig();
  const log = createLogger(cfg.logLevel);
  const pool = createPool(cfg.database, log);
  const auth = createAuth(cfg, pool);

  await migrate(pool, auth, log);

  const app = createApp({ cfg, pool, auth, log });
  const server = serve({ fetch: app.fetch, port: cfg.port, hostname: "0.0.0.0" }, (info) =>
    log.info("listening", { port: info.port, baseUrl: cfg.baseUrl, env: cfg.env }),
  );

  let stopping = false;
  const shutdown = (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.info("shutting down", { signal });
    const force = setTimeout(() => process.exit(1), 10_000);
    force.unref();
    server.close(() => {
      pool.end().finally(() => process.exit(0));
    });
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

main().catch((e) => {
  process.stderr.write(JSON.stringify({ level: "error", msg: "startup failed", ...errFields(e) }) + "\n");
  process.exit(1);
});
