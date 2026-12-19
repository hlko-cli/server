import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";

const base = {
  BETTER_AUTH_URL: "https://accounts.example.com",
  BETTER_AUTH_SECRET: "x".repeat(40),
  DATABASE_URL: "postgres://u:p@localhost:5432/db",
  DATABASE_SSL: "disable",
};

describe("loadConfig", () => {
  it("accepts a minimal valid environment and applies defaults", () => {
    const c = loadConfig(base);
    expect(c.port).toBe(3000);
    expect(c.trustProxy).toBe(true);
    expect(c.allowSignup).toBe(true);
    expect(c.database.ssl).toBe(false);
    expect(c.baseUrl).toBe("https://accounts.example.com");
  });

  it("builds the connection string from DB_* parts and escapes the password", () => {
    const c = loadConfig({
      ...base,
      DATABASE_URL: undefined,
      DB_HOST: "db.internal",
      DB_NAME: "accounts",
      DB_USER: "acc",
      DB_PASSWORD: "p@ss/word:1",
    });
    expect(c.database.connectionString).toBe("postgres://acc:p%40ss%2Fword%3A1@db.internal:5432/accounts");
  });

  it("rejects a short secret, a missing database and a plain-http production URL", () => {
    expect(() => loadConfig({ ...base, BETTER_AUTH_SECRET: "short" })).toThrow(/at least 32/);
    expect(() => loadConfig({ ...base, DATABASE_URL: undefined })).toThrow(/DATABASE_URL/);
    expect(() => loadConfig({ ...base, NODE_ENV: "production", BETTER_AUTH_URL: "http://accounts.example.com" })).toThrow(/https/);
  });

  it("allows http for localhost", () => {
    expect(() => loadConfig({ ...base, NODE_ENV: "production", BETTER_AUTH_URL: "http://localhost:3000" })).not.toThrow();
  });

  it("parses boolean flags", () => {
    const c = loadConfig({ ...base, ALLOW_SIGNUP: "false", TRUST_PROXY: "false" });
    expect(c.allowSignup).toBe(false);
    expect(c.trustProxy).toBe(false);
  });
});
