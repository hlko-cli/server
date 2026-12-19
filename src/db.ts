import pg from "pg";
import type { Config } from "./config.js";
import { errFields, type Logger } from "./logger.js";

export function createPool(cfg: Config["database"], log: Logger): pg.Pool {
  const pool = new pg.Pool({
    connectionString: cfg.connectionString,
    ssl: cfg.ssl,
    max: cfg.poolMax,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  });
  // An idle client erroring (e.g. the database restarted) must not crash the process.
  pool.on("error", (e) => log.error("idle database client error", errFields(e)));
  return pool;
}
