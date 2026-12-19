import { randomUUID } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import type { Context, MiddlewareHandler } from "hono";
import type { Logger } from "../logger.js";
import type { AppEnv } from "../types.js";

/**
 * The real peer address. Behind the AWS load balancer the last X-Forwarded-For
 * entry is the address the balancer saw; earlier entries are client-supplied
 * and must not be trusted.
 */
export function resolveClientIp(c: Context, trustProxy: boolean): string {
  if (trustProxy) {
    const last = c.req.header("x-forwarded-for")?.split(",").pop()?.trim();
    if (last) return last;
  }
  try {
    return getConnInfo(c).remote.address ?? "unknown";
  } catch {
    return "unknown";
  }
}

/** Assigns a request id and client IP, and writes one access-log line (no query string, no bodies). */
export function requestContext(opts: { trustProxy: boolean; log: Logger }): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const start = Date.now();
    const requestId = randomUUID();
    c.set("requestId", requestId);
    c.set("clientIp", resolveClientIp(c, opts.trustProxy));
    c.header("X-Request-Id", requestId);
    await next();
    if (c.req.path === "/healthz") return; // keep load-balancer probes out of the logs
    opts.log.info("request", {
      requestId,
      method: c.req.method,
      path: c.req.path,
      status: c.res.status,
      ms: Date.now() - start,
      ip: c.get("clientIp"),
    });
  };
}
