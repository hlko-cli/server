import { z } from "zod";

// Go's encoding/json writes []byte as standard base64 with padding.
const base64 = (minLen: number, maxLen: number) =>
  z
    .string()
    .min(minLen)
    .max(maxLen)
    .regex(/^[A-Za-z0-9+/]+={0,2}$/, "must be base64");

/** The vault key, wrapped (encrypted) by the client. The server never sees it in clear. */
export const wrappedKeySchema = z.object({
  v: z.literal(1),
  kdf: z.literal("argon2id"),
  params: z.object({
    time: z.number().int().min(1).max(10),
    memoryKiB: z.number().int().min(8).max(1_048_576),
    threads: z.number().int().min(1).max(64),
  }),
  salt: base64(16, 128),
  nonce: base64(16, 32),
  ciphertext: base64(24, 1024),
});
export type WrappedKey = z.infer<typeof wrappedKeySchema>;

export const putVaultSchema = z.object({ wrapped: wrappedKeySchema });

export const serverIdSchema = z.string().regex(/^[a-f0-9]{16}$/, "invalid server id");

/** A saved SSH server. secretEnc is ciphertext produced by the client. */
export const serverRecordSchema = z.object({
  id: serverIdSchema,
  name: z.string().trim().min(1).max(100),
  host: z
    .string()
    .trim()
    .min(1)
    .max(255)
    .regex(/^[^\s/@]+$/, "invalid host"),
  port: z.number().int().min(1).max(65535),
  username: z.string().trim().min(1).max(64),
  auth: z.enum(["password", "key"]),
  fingerprint: z.string().max(100).regex(/^(SHA256:[A-Za-z0-9+/]{20,64}={0,2})?$/, "invalid fingerprint"),
  secretEnc: base64(24, 65_536),
});
export type ServerRecord = z.infer<typeof serverRecordSchema>;
