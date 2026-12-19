import type pg from "pg";
import type { Auth } from "./auth.js";
import type { Config } from "./config.js";
import type { Logger } from "./logger.js";

/** Per-request values set by middleware. */
export type AppEnv = {
  Variables: {
    requestId: string;
    clientIp: string;
    userId: string;
  };
};

export interface Deps {
  cfg: Config;
  pool: pg.Pool;
  auth: Auth;
  log: Logger;
}
