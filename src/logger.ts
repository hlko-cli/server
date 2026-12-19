import type { LogLevel } from "./config.js";

const order: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export interface Logger {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
}

/** JSON-lines logger (CloudWatch friendly). Never pass secrets or request bodies. */
export function createLogger(level: LogLevel): Logger {
  const min = order[level];
  const write = (l: LogLevel, msg: string, fields?: Record<string, unknown>) => {
    if (order[l] < min) return;
    const line = JSON.stringify({ level: l, time: new Date().toISOString(), msg, ...fields });
    (l === "error" ? process.stderr : process.stdout).write(line + "\n");
  };
  return {
    debug: (m, f) => write("debug", m, f),
    info: (m, f) => write("info", m, f),
    warn: (m, f) => write("warn", m, f),
    error: (m, f) => write("error", m, f),
  };
}

export function errFields(e: unknown): Record<string, unknown> {
  if (e instanceof Error) return { error: e.message, stack: e.stack };
  return { error: String(e) };
}
