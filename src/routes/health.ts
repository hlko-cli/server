import { Hono } from "hono";
import type { AppEnv, Deps } from "../types.js";

export function healthRoutes(d: Deps): Hono<AppEnv> {
  const r = new Hono<AppEnv>();
  // Liveness: the process is up. Used by the load balancer.
  r.get("/healthz", (c) => c.json({ status: "ok" }));
  // Readiness: the database answers.
  r.get("/readyz", async (c) => {
    try {
      await d.pool.query("select 1");
      return c.json({ status: "ready" });
    } catch {
      return c.json({ status: "database unavailable" }, 503);
    }
  });
  return r;
}
