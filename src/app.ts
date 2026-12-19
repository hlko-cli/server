import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { secureHeaders } from "hono/secure-headers";
import { ZodError } from "zod";
import { HttpError } from "./errors.js";
import { errFields } from "./logger.js";
import { createLimiter, rateLimit } from "./middleware/rateLimit.js";
import { requestContext } from "./middleware/requestContext.js";
import { healthRoutes } from "./routes/health.js";
import { serverRoutes } from "./routes/servers.js";
import { vaultRoutes } from "./routes/vault.js";
import type { AppEnv, Deps } from "./types.js";

const tooLarge = (c: import("hono").Context) => c.json({ message: "Request body too large." }, 413);

export function createApp(d: Deps): Hono<AppEnv> {
  const app = new Hono<AppEnv>();

  app.use("*", requestContext({ trustProxy: d.cfg.trustProxy, log: d.log }));
  app.use("*", secureHeaders());

  app.route("/", healthRoutes(d));

  // Better Auth: sign-up, sign-in, TOTP, password change, sign-out. Its own
  // database-backed limiter guards the credential endpoints; this call only
  // pins x-client-ip to the address we resolved so callers cannot spoof it.
  app.use("/api/auth/*", bodyLimit({ maxSize: 64 * 1024, onError: tooLarge }));
  app.on(["GET", "POST"], "/api/auth/*", (c) => {
    const headers = new Headers(c.req.raw.headers);
    headers.set("x-client-ip", c.get("clientIp"));
    return d.auth.handler(new Request(c.req.raw, { headers }));
  });

  // The app's own API: authenticated, size-limited, rate-limited per IP.
  const apiLimit = rateLimit(createLimiter({ windowMs: 60_000, max: 300 }));
  for (const base of ["/api/vault", "/api/servers"]) {
    app.use(base, apiLimit);
    app.use(`${base}/*`, apiLimit);
    app.use(base, bodyLimit({ maxSize: 256 * 1024, onError: tooLarge }));
    app.use(`${base}/*`, bodyLimit({ maxSize: 256 * 1024, onError: tooLarge }));
  }
  app.route("/api/vault", vaultRoutes(d));
  app.route("/api/servers", serverRoutes(d));

  app.notFound((c) => c.json({ message: "Not found." }, 404));

  app.onError((err, c) => {
    if (err instanceof HttpError) return c.json({ message: err.message }, err.status);
    if (err instanceof ZodError) {
      const issue = err.issues[0];
      const where = issue?.path.length ? `${issue.path.join(".")}: ` : "";
      return c.json({ message: `Invalid request: ${where}${issue?.message ?? "bad input"}` }, 400);
    }
    d.log.error("unhandled error", { requestId: c.get("requestId"), ...errFields(err) });
    return c.json({ message: "Internal error." }, 500);
  });

  return app;
}
