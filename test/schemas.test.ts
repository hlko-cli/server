import { describe, expect, it } from "vitest";
import { putVaultSchema, serverRecordSchema } from "../src/schemas.js";

const wrapped = {
  v: 1,
  kdf: "argon2id",
  params: { time: 3, memoryKiB: 65536, threads: 4 },
  salt: "AAAAAAAAAAAAAAAAAAAAAA==",
  nonce: "AAAAAAAAAAAAAAAA",
  ciphertext: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
};

const record = {
  id: "0123456789abcdef",
  name: "web",
  host: "10.0.0.5",
  port: 22,
  username: "ubuntu",
  auth: "key",
  fingerprint: "SHA256:" + "A".repeat(43),
  secretEnc: "A".repeat(64),
};

describe("putVaultSchema", () => {
  it("accepts the client's wrapped key", () => {
    expect(putVaultSchema.parse({ wrapped }).wrapped.params.threads).toBe(4);
  });
  it("rejects hostile or malformed parameters", () => {
    expect(() => putVaultSchema.parse({ wrapped: { ...wrapped, params: { time: 3, memoryKiB: 2 ** 30, threads: 4 } } })).toThrow();
    expect(() => putVaultSchema.parse({ wrapped: { ...wrapped, kdf: "md5" } })).toThrow();
    expect(() => putVaultSchema.parse({ wrapped: { ...wrapped, salt: "not base64!" } })).toThrow();
    expect(() => putVaultSchema.parse({})).toThrow();
  });
});

describe("serverRecordSchema", () => {
  it("accepts a record and an empty fingerprint", () => {
    expect(serverRecordSchema.parse(record).host).toBe("10.0.0.5");
    expect(serverRecordSchema.parse({ ...record, fingerprint: "" }).fingerprint).toBe("");
  });
  it("rejects bad ids, ports, hosts, auth methods and fingerprints", () => {
    expect(() => serverRecordSchema.parse({ ...record, id: "../etc" })).toThrow();
    expect(() => serverRecordSchema.parse({ ...record, port: 70000 })).toThrow();
    expect(() => serverRecordSchema.parse({ ...record, host: "user@host" })).toThrow();
    expect(() => serverRecordSchema.parse({ ...record, auth: "token" })).toThrow();
    expect(() => serverRecordSchema.parse({ ...record, fingerprint: "MD5:abc" })).toThrow();
    expect(() => serverRecordSchema.parse({ ...record, secretEnc: "" })).toThrow();
  });
});
