import { betterAuth } from "better-auth";
import { twoFactor, username } from "better-auth/plugins";
import type pg from "pg";
import type { Config } from "./config.js";

/**
 * Better Auth configured for fc-launcher accounts:
 *  - a unique username and a password (no email is used or verified; the client
 *    sends a reserved placeholder address because Better Auth requires the field),
 *  - a mandatory TOTP second factor (authenticator app) with backup codes,
 *  - database-backed rate limiting, strict on the credential endpoints.
 *
 * The client sends the real peer address in the x-client-ip header, which
 * app.ts sets itself, overwriting anything the caller supplied.
 */
export function createAuth(cfg: Config, pool: pg.Pool) {
  return betterAuth({
    appName: cfg.totpIssuer,
    baseURL: cfg.baseUrl,
    secret: cfg.authSecret,
    database: pool,
    emailAndPassword: {
      enabled: true,
      disableSignUp: !cfg.allowSignup,
      requireEmailVerification: false,
      autoSignIn: true,
      minPasswordLength: 10,
      maxPasswordLength: 128,
    },
    session: {
      expiresIn: 60 * 60 * 24 * 7,
      updateAge: 60 * 60 * 24,
    },
    plugins: [
      username({
        minUsernameLength: 3,
        maxUsernameLength: 32,
        usernameValidator: (name: string) => /^[a-zA-Z0-9_.-]+$/.test(name),
      }),
      twoFactor({ issuer: cfg.totpIssuer }),
    ],
    rateLimit: {
      enabled: true,
      window: 60,
      max: 100,
      storage: "database",
      customRules: {
        "/sign-in/username": { window: 60, max: 5 },
        "/two-factor/verify-totp": { window: 60, max: 5 },
        "/two-factor/verify-backup-code": { window: 60, max: 5 },
        "/change-password": { window: 60, max: 5 },
        "/sign-up/email": { window: 3600, max: 10 },
        "/is-username-available": { window: 60, max: 20 },
      },
    },
    advanced: {
      useSecureCookies: cfg.env === "production",
      ipAddress: { ipAddressHeaders: ["x-client-ip"] },
    },
  });
}

export type Auth = ReturnType<typeof createAuth>;
