import { readFileSync } from "node:fs";
import type { ConnectionOptions } from "node:tls";
import { z } from "zod";

const flag = z
  .enum(["true", "false"])
  .transform((v) => v === "true");

const schema = z
  .object({
    NODE_ENV: z.enum(["development", "production", "test"]).default("production"),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    BETTER_AUTH_URL: z.string().url(),
    BETTER_AUTH_SECRET: z.string().min(32, "BETTER_AUTH_SECRET must be at least 32 characters"),
    DATABASE_URL: z.string().url().optional(),
    DB_HOST: z.string().min(1).optional(),
    DB_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
    DB_NAME: z.string().min(1).optional(),
    DB_USER: z.string().min(1).optional(),
    DB_PASSWORD: z.string().min(1).optional(),
    DATABASE_SSL: z.enum(["disable", "require", "verify-full"]).default("verify-full"),
    DATABASE_SSL_CA_PATH: z.string().min(1).optional(),
    DB_POOL_MAX: z.coerce.number().int().min(1).max(50).default(10),
    TRUST_PROXY: flag.default("true"),
    ALLOW_SIGNUP: flag.default("true"),
    TOTP_ISSUER: z.string().min(1).max(64).default("fc-launcher"),
    MAX_SERVERS_PER_USER: z.coerce.number().int().min(1).max(5000).default(500),
    LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  })
  .superRefine((v, ctx) => {
    const hasParts = v.DB_HOST && v.DB_NAME && v.DB_USER && v.DB_PASSWORD;
    if (!v.DATABASE_URL && !hasParts) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "set DATABASE_URL, or DB_HOST + DB_NAME + DB_USER + DB_PASSWORD",
      });
    }
    const url = new URL(v.BETTER_AUTH_URL);
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (v.NODE_ENV === "production" && url.protocol !== "https:" && !local) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["BETTER_AUTH_URL"],
        message: "must be an https URL in production",
      });
    }
  });

export type LogLevel = "debug" | "info" | "warn" | "error";

export interface Config {
  env: "development" | "production" | "test";
  port: number;
  baseUrl: string;
  authSecret: string;
  database: {
    connectionString: string;
    ssl: false | ConnectionOptions;
    poolMax: number;
  };
  trustProxy: boolean;
  allowSignup: boolean;
  totpIssuer: string;
  maxServersPerUser: number;
  logLevel: LogLevel;
}

/** Parses and validates the environment. Throws one readable error listing every problem. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const lines = parsed.error.issues.map((i) => ` - ${i.path.join(".") || "(env)"}: ${i.message}`);
    throw new Error(`Invalid configuration:\n${lines.join("\n")}`);
  }
  const v = parsed.data;

  const connectionString =
    v.DATABASE_URL ??
    `postgres://${encodeURIComponent(v.DB_USER!)}:${encodeURIComponent(v.DB_PASSWORD!)}@${v.DB_HOST}:${v.DB_PORT}/${encodeURIComponent(v.DB_NAME!)}`;

  let ssl: false | ConnectionOptions = false;
  if (v.DATABASE_SSL === "require") {
    ssl = { rejectUnauthorized: false }; // encrypted, certificate not verified
  } else if (v.DATABASE_SSL === "verify-full") {
    ssl = { rejectUnauthorized: true };
    if (v.DATABASE_SSL_CA_PATH) ssl.ca = readFileSync(v.DATABASE_SSL_CA_PATH, "utf8");
  }

  return {
    env: v.NODE_ENV,
    port: v.PORT,
    baseUrl: v.BETTER_AUTH_URL.replace(/\/+$/, ""),
    authSecret: v.BETTER_AUTH_SECRET,
    database: { connectionString, ssl, poolMax: v.DB_POOL_MAX },
    trustProxy: v.TRUST_PROXY,
    allowSignup: v.ALLOW_SIGNUP,
    totpIssuer: v.TOTP_ISSUER,
    maxServersPerUser: v.MAX_SERVERS_PER_USER,
    logLevel: v.LOG_LEVEL,
  };
}
