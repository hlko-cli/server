import { Hono } from "hono";
import { HttpError } from "../errors.js";
import { requireUser } from "../middleware/requireUser.js";
import { deleteServer, listServers, upsertServer } from "../repositories/serverRepo.js";
import { serverIdSchema, serverRecordSchema } from "../schemas.js";
import type { AppEnv, Deps } from "../types.js";

/** /api/servers: the user's saved SSH servers (credentials arrive already encrypted). */
export function serverRoutes(d: Deps): Hono<AppEnv> {
  const r = new Hono<AppEnv>();
  r.use("*", requireUser(d.auth));

  r.get("/", async (c) => c.json({ servers: await listServers(d.pool, c.get("userId")) }));

  r.put("/:id", async (c) => {
    const id = serverIdSchema.parse(c.req.param("id"));
    const body = await c.req.json().catch(() => {
      throw new HttpError(400, "Body must be JSON.");
    });
    const rec = serverRecordSchema.parse(body);
    if (rec.id !== id) throw new HttpError(400, "The id in the body must match the URL.");
    await upsertServer(d.pool, c.get("userId"), rec, d.cfg.maxServersPerUser);
    return c.json({ ok: true });
  });

  r.delete("/:id", async (c) => {
    const id = serverIdSchema.parse(c.req.param("id"));
    await deleteServer(d.pool, c.get("userId"), id);
    return c.body(null, 204);
  });

  return r;
}
