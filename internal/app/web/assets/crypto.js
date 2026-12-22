// Browser-side decryption of the launcher's vault format.
//
// The vault key is wrapped with a KEK derived from the account password using
// Argon2id and AES-256-GCM (AAD "fc-launcher/vault-key/v1"). Each SSH secret
// is AES-256-GCM sealed with the vault key and the server record id as AAD.
// Everything here matches internal/vault in the launcher; nothing is sent
// anywhere, and keys are cleared when the vault is locked or the page closes.
(function () {
  "use strict";

  const WRAP_AAD = new TextEncoder().encode("fc-launcher/vault-key/v1");
  const KEY_LEN = 32;

  function b64decode(s) {
    if (typeof s !== "string") throw new Error("invalid vault data");
    let bin;
    try {
      bin = atob(s);
    } catch (err) {
      throw new Error("invalid vault data");
    }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function zero(bytes) {
    if (bytes && typeof bytes.fill === "function") bytes.fill(0);
  }

  async function openGCM(keyBytes, nonce, ciphertext, aad) {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, ciphertext);
    return new Uint8Array(pt);
  }

  async function unwrapVault(password, wrapped) {
    if (!wrapped || typeof wrapped !== "object") throw new Error("vault data is missing");
    if (wrapped.v !== 1 || wrapped.kdf !== "argon2id") throw new Error("unsupported vault format");
    const p = wrapped.params || {};
    const time = Number(p.time);
    const memoryKiB = Number(p.memoryKiB);
    const threads = Number(p.threads);
    if (!Number.isInteger(time) || time < 1 || time > 10 ||
        !Number.isInteger(memoryKiB) || memoryKiB < 8 || memoryKiB > (1 << 20) ||
        !Number.isInteger(threads) || threads < 1 || threads > 255) {
      throw new Error("vault parameters out of range");
    }
    const salt = b64decode(wrapped.salt);
    const nonce = b64decode(wrapped.nonce);
    const ciphertext = b64decode(wrapped.ciphertext);
    if (salt.length < 16 || nonce.length !== 12 || ciphertext.length < 16) {
      throw new Error("vault data is malformed");
    }
    if (!window.hashwasm || typeof window.hashwasm.argon2id !== "function") {
      throw new Error("Argon2id module failed to load");
    }
    const pw = new TextEncoder().encode(password);
    let kek;
    try {
      kek = await window.hashwasm.argon2id({
        password: pw,
        salt: salt,
        parallelism: threads,
        iterations: time,
        memorySize: memoryKiB,
        hashLength: KEY_LEN,
        outputType: "binary",
      });
      if (!(kek instanceof Uint8Array)) kek = new Uint8Array(kek);
    } finally {
      zero(pw);
    }
    let key;
    try {
      key = await openGCM(kek, nonce, ciphertext, WRAP_AAD);
    } catch (err) {
      throw new Error("wrong password");
    } finally {
      zero(kek);
    }
    if (key.length !== KEY_LEN) {
      zero(key);
      throw new Error("vault key has an unexpected length");
    }
    return key;
  }

  async function decryptSecret(vaultKey, secretEncBase64, serverId) {
    if (!vaultKey || vaultKey.length !== KEY_LEN) throw new Error("vault is locked");
    const blob = b64decode(secretEncBase64);
    if (blob.length < 12 + 16) throw new Error("stored secret is malformed");
    const nonce = blob.slice(0, 12);
    const ciphertext = blob.slice(12);
    const aad = new TextEncoder().encode(String(serverId));
    let pt;
    try {
      pt = await openGCM(vaultKey, nonce, ciphertext, aad);
    } catch (err) {
      throw new Error("decryption failed (wrong key or corrupted data)");
    }
    return new TextDecoder().decode(pt);
  }

  window.HLKO_Crypto = { unwrapVault, decryptSecret, zero };
})();
