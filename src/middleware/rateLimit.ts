import type { MiddlewareHandler } from "hono";
import type { AppEnv } from "../types.js";

export interface Limiter {
  check(key: string): { allowed: boolean; retryAfterSec: number };
  sweep(): void;
}

/** Fixed-window counter per key, in memory (one per process). */
export function createLimiter(opts: { windowMs: number; max: number; now?: () => number }): Limiter {
  const now = opts.now ?? Date.now;
  const hits = new Map<string, { count: number; resetAt: number }>();
  return {
    check(key) {
      const t = now();
      const h = hits.get(key);
      if (!h || h.resetAt <= t) {
        hits.set(key, { count: 1, resetAt: t + opts.windowMs });
        return { allowed: true, retryAfterSec: 0 };
      }
      h.count += 1;
      if (h.count > opts.max) return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((h.resetAt - t) / 1000)) };
      return { allowed: true, retryAfterSec: 0 };
    },
    sweep() {
      const t = now();
      for (const [k, h] of hits) if (h.resetAt <= t) hits.delete(k);
    },
  };
}

/** Rejects with 429 when the caller's IP exceeds the limiter. */
export function rateLimit(limiter: Limiter): MiddlewareHandler<AppEnv> {
  const timer = setInterval(() => limiter.sweep(), 60_000);
  timer.unref();
  return async (c, next) => {
    const r = limiter.check(c.get("clientIp"));
    if (!r.allowed) {
      c.header("Retry-After", String(r.retryAfterSec));
      return c.json({ message: "Too many requests; slow down." }, 429);
    }
    await next();
  };
}
