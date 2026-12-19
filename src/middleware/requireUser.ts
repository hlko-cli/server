import type { MiddlewareHandler } from "hono";
import type { Auth } from "../auth.js";
import type { AppEnv } from "../types.js";

/**
 * Requires a signed-in user whose authenticator (TOTP) setup is complete. A
 * session created during registration, before the first code is confirmed,
 * cannot reach the vault or the saved servers.
 */
export function requireUser(auth: Auth): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    if (!session) return c.json({ message: "Not signed in." }, 401);
    const user = session.user as { id: string; twoFactorEnabled?: boolean | null };
    if (!user.twoFactorEnabled) {
      return c.json({ message: "Finish setting up your authenticator app first." }, 403);
    }
    c.set("userId", user.id);
    await next();
  };
}
