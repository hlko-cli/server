import { Hono } from "hono";
import { HttpError } from "../errors.js";
import { requireUser } from "../middleware/requireUser.js";
import { getVault, putVault } from "../repositories/vaultRepo.js";
import { putVaultSchema } from "../schemas.js";
import type { AppEnv, Deps } from "../types.js";

/** GET/PUT /api/vault: the user's wrapped vault key. */
export function vaultRoutes(d: Deps): Hono<AppEnv> {
  const r = new Hono<AppEnv>();
  r.use("*", requireUser(d.auth));

  r.get("/", async (c) => {
    const wrapped = await getVault(d.pool, c.get("userId"));
    if (!wrapped) throw new HttpError(404, "No vault yet.");
    return c.json({ wrapped });
  });

  r.put("/", async (c) => {
    const body = await c.req.json().catch(() => {
      throw new HttpError(400, "Body must be JSON.");
    });
    const { wrapped } = putVaultSchema.parse(body);
    await putVault(d.pool, c.get("userId"), wrapped);
    return c.json({ ok: true });
  });

  return r;
}
