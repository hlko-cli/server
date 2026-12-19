import type pg from "pg";
import type { WrappedKey } from "../schemas.js";

export async function getVault(pool: pg.Pool, userId: string): Promise<WrappedKey | null> {
  const r = await pool.query<{ wrapped: WrappedKey }>("select wrapped from app_vault where user_id = $1", [userId]);
  return r.rows[0]?.wrapped ?? null;
}

export async function putVault(pool: pg.Pool, userId: string, wrapped: WrappedKey): Promise<void> {
  await pool.query(
    `insert into app_vault (user_id, wrapped) values ($1, $2::jsonb)
     on conflict (user_id) do update set wrapped = excluded.wrapped, updated_at = now()`,
    [userId, JSON.stringify(wrapped)],
  );
}
