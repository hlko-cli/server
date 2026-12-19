import type pg from "pg";
import type { Logger } from "./logger.js";

/**
 * Tables owned by this app. Better Auth's own tables (user, session, account,
 * verification, twoFactor, rateLimit) are created by its migrator at startup.
 * Append new migrations; never edit one that has shipped.
 */
export const appMigrations: { id: string; sql: string }[] = [
  {
    id: "001_vault_and_servers",
    sql: `
      create table app_vault (
        user_id    text primary key references "user"(id) on delete cascade,
        wrapped    jsonb not null,
        updated_at timestamptz not null default now()
      );

      create table app_ssh_server (
        user_id     text not null references "user"(id) on delete cascade,
        id          text not null,
        name        text not null,
        host        text not null,
        port        integer not null check (port between 1 and 65535),
        username    text not null,
        auth        text not null check (auth in ('password', 'key')),
        fingerprint text not null default '',
        secret_enc  text not null,
        created_at  timestamptz not null default now(),
        updated_at  timestamptz not null default now(),
        primary key (user_id, id)
      );
    `,
  },
];

/** Applies pending app migrations, each in its own transaction. */
export async function runAppMigrations(pool: pg.Pool, log: Logger): Promise<void> {
  await pool.query(
    `create table if not exists app_schema_migrations (
       id text primary key,
       applied_at timestamptz not null default now()
     )`,
  );
  for (const m of appMigrations) {
    const client = await pool.connect();
    try {
      const done = await client.query("select 1 from app_schema_migrations where id = $1", [m.id]);
      if (done.rowCount) continue;
      await client.query("begin");
      try {
        await client.query(m.sql);
        await client.query("insert into app_schema_migrations (id) values ($1)", [m.id]);
        await client.query("commit");
        log.info("applied migration", { id: m.id });
      } catch (e) {
        await client.query("rollback");
        throw e;
      }
    } finally {
      client.release();
    }
  }
}
