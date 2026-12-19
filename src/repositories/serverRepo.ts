import type pg from "pg";
import { HttpError } from "../errors.js";
import type { ServerRecord } from "../schemas.js";

interface Row {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  auth: "password" | "key";
  fingerprint: string;
  secret_enc: string;
}

const toRecord = (r: Row): ServerRecord => ({
  id: r.id,
  name: r.name,
  host: r.host,
  port: r.port,
  username: r.username,
  auth: r.auth,
  fingerprint: r.fingerprint,
  secretEnc: r.secret_enc,
});

export async function listServers(pool: pg.Pool, userId: string): Promise<ServerRecord[]> {
  const r = await pool.query<Row>(
    `select id, name, host, port, username, auth, fingerprint, secret_enc
       from app_ssh_server where user_id = $1 order by lower(name), id`,
    [userId],
  );
  return r.rows.map(toRecord);
}

/** Inserts or updates a server. A new server beyond the per-user limit is rejected. */
export async function upsertServer(pool: pg.Pool, userId: string, rec: ServerRecord, maxPerUser: number): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query("begin");
    // Serialise writers for this user so the limit check cannot be raced.
    await client.query("select pg_advisory_xact_lock(hashtext($1))", [userId]);
    const exists = await client.query("select 1 from app_ssh_server where user_id = $1 and id = $2", [userId, rec.id]);
    if (!exists.rowCount) {
      const count = await client.query<{ n: string }>("select count(*) as n from app_ssh_server where user_id = $1", [userId]);
      if (Number(count.rows[0]?.n ?? 0) >= maxPerUser) {
        throw new HttpError(409, `server limit reached (${maxPerUser})`);
      }
    }
    await client.query(
      `insert into app_ssh_server (user_id, id, name, host, port, username, auth, fingerprint, secret_enc)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       on conflict (user_id, id) do update set
         name = excluded.name, host = excluded.host, port = excluded.port, username = excluded.username,
         auth = excluded.auth, fingerprint = excluded.fingerprint, secret_enc = excluded.secret_enc,
         updated_at = now()`,
      [userId, rec.id, rec.name, rec.host, rec.port, rec.username, rec.auth, rec.fingerprint, rec.secretEnc],
    );
    await client.query("commit");
  } catch (e) {
    await client.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }
}

export async function deleteServer(pool: pg.Pool, userId: string, id: string): Promise<void> {
  await pool.query("delete from app_ssh_server where user_id = $1 and id = $2", [userId, id]);
}
