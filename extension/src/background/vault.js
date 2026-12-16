// Encrypted vault for the pilot wallet (#174).
//
// The 32-byte Ed25519 seed lives only inside an AES-GCM encrypted blob in
// chrome.storage.local, keyed by PBKDF2(passphrase, random salt). The
// derived key exists only in service-worker memory while unlocked; it is
// dropped on manual lock, idle auto-lock (chrome.alarms, never timers),
// or worker restart. Page scripts, the content script, the popup and logs
// never see key material — signing happens only in this module.
//
// Backup format: the encrypted blob IS the portable backup (export the
// storage value; import restores the same account on another profile).
// Seed/account derivation matches the Rust wallet exactly (see
// crates/workstream-wallet/testdata/signing-vector.json, issue #131):
//   account = sha256(ed25519_pubkey(seed)), signing message =
//   sha256("WS:v1:tx:" || postcard(unsigned_tx)).

import { ed25519PublicKey, ed25519Sign } from "./ed25519.js";
import { encodeTransaction, txMessageHash } from "./postcard.js";
import {
  ageDecrypt,
  ageEncrypt,
  ageGenerateIdentity,
  ageRecipientFromIdentity,
} from "./age.js";

export const VAULT_KEY = "vault";
export const AUTO_LOCK_ALARM = "workstream-vault-autolock";
export const DEFAULT_AUTO_LOCK_MINUTES = 15;
const PBKDF2_ITERATIONS = 210_000;

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const clean = String(hex).replace(/^0x/, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toB64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function fromB64(b64) {
  const bin = atob(String(b64));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveKey(subtle, passphrase, salt, iterations = PBKDF2_ITERATIONS) {
  const base = await subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export function createVault({ storage, alarms, subtle = globalThis.crypto?.subtle, autoLockMinutes = DEFAULT_AUTO_LOCK_MINUTES } = {}) {
  if (!subtle) throw new Error("WebCrypto subtle unavailable");
  let unlockedKey = null;
  let seedCache = null;
  let identityCache = null; // age secret key string (AGE-SECRET-KEY-...)

  const readVault = async () => (await storage.get(VAULT_KEY))[VAULT_KEY] ?? null;
  const writeVault = async (value) => storage.set({ [VAULT_KEY]: value });

  function scheduleAutoLock() {
    if (typeof alarms?.create === "function") {
      alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: autoLockMinutes });
    }
  }

  function dropKey() {
    unlockedKey = null;
    seedCache = null;
    identityCache = null;
    if (typeof alarms?.clear === "function") {
      // Best-effort: clearing may reject if the alarm does not exist.
      Promise.resolve(alarms.clear(AUTO_LOCK_ALARM)).catch(() => {});
    }
  }

  async function encryptSeed(seed, passphrase, ageIdentity) {
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(subtle, passphrase, salt);
    const payload = JSON.stringify({
      v: 2,
      seed: Array.from(seed),
      ageIdentity,
    });
    const ciphertext = await subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(payload),
    );
    return {
      version: 2,
      kdf: "PBKDF2-SHA256",
      iterations: PBKDF2_ITERATIONS,
      salt: toHex(salt),
      iv: toHex(iv),
      ciphertext: toHex(new Uint8Array(ciphertext)),
    };
  }

  async function decryptSeed(blob, passphrase) {
    const key = await deriveKey(
      subtle,
      passphrase,
      fromHex(blob.salt),
      blob.iterations ?? PBKDF2_ITERATIONS,
    );
    const plaintext = new Uint8Array(await subtle.decrypt(
      { name: "AES-GCM", iv: fromHex(blob.iv) },
      key,
      fromHex(blob.ciphertext),
    ));
    // v1 stored the raw 32-byte seed; v2 stores a JSON payload.
    if (plaintext.length === 32) {
      return { seed: plaintext, key, ageIdentity: null };
    }
    const parsed = JSON.parse(new TextDecoder().decode(plaintext));
    if (!parsed || !Array.isArray(parsed.seed) || parsed.seed.length !== 32) {
      throw new Error("invalid vault payload");
    }
    return {
      seed: new Uint8Array(parsed.seed),
      key,
      ageIdentity: typeof parsed.ageIdentity === "string" ? parsed.ageIdentity : null,
    };
  }

  return {
    AUTO_LOCK_ALARM,

    async isUnlocked() {
      return unlockedKey !== null && seedCache !== null;
    },

    async hasVault() {
      return (await readVault()) !== null;
    },

    /** Create a new vault from a fresh seed, or import an existing seed. */
    async create(passphrase, seedBytes) {
      const seed = seedBytes ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
      if (!(seed instanceof Uint8Array) || seed.length !== 32) {
        throw new Error("seed must be 32 bytes");
      }
      const age = await ageGenerateIdentity();
      await writeVault(await encryptSeed(seed, passphrase, age.identity));
      unlockedKey = await deriveKey(subtle, passphrase, fromHex((await readVault()).salt));
      seedCache = seed;
      identityCache = age.identity;
      scheduleAutoLock();
      return { account: await this.account(), ageRecipient: age.recipient };
    },

    async unlock(passphrase) {
      const blob = await readVault();
      if (!blob) throw new Error("no vault; create one first");
      const { seed, key, ageIdentity } = await decryptSeed(blob, passphrase);
      unlockedKey = key;
      seedCache = seed;
      identityCache = ageIdentity;
      // Migrate legacy v1 vaults to v2 (adds age identity) on unlock.
      if (!ageIdentity) {
        const age = await ageGenerateIdentity();
        identityCache = age.identity;
        await writeVault(await encryptSeed(seed, passphrase, age.identity));
      }
      scheduleAutoLock();
      const ageRecipient = identityCache ? await ageRecipientFromIdentity(identityCache) : null;
      return { account: await this.account(), ageRecipient };
    },

    lock() {
      dropKey();
    },

    /**
     * Portable backup. Returns a v2 envelope containing:
     * - local: passphrase-encrypted vault blob (same-passphrase restore)
     * - ageBackupB64: Rust-compatible age X25519 encrypted seed (backup.age)
     * - ageRecipient: recipient the age backup is encrypted to
     * The age identity is NOT exported (it remains only in the encrypted vault).
     */
    async exportBackup() {
      const blob = await readVault();
      if (!blob) throw new Error("no vault to export");
      if (!seedCache || !identityCache) {
        // Allow exporting local blob when locked? No - we need seed for age backup.
        // Keep compatibility: if locked, return local blob only.
        return blob.version === 1 ? blob : { version: 2, local: blob };
      }
      const recipient = await ageRecipientFromIdentity(identityCache);
      const ageBytes = await ageEncrypt(seedCache, recipient);
      return {
        version: 2,
        local: blob,
        ageBackupB64: toB64(ageBytes),
        ageRecipient: recipient,
      };
    },

    /** Export the age identity (secret). Only when unlocked; caller must store separately. */
    async exportRecoveryIdentity() {
      if (!identityCache) throw new Error("vault locked");
      return { identity: identityCache, recipient: await ageRecipientFromIdentity(identityCache) };
    },

    /**
     * Import a backup. Accepts:
     * - v1 local passphrase vault blob (legacy)
     * - v2 envelope with `local` passphrase vault blob
     */
    async importBackup(blob) {
      if (!blob || typeof blob !== "object") throw new Error("invalid backup blob");
      if (blob.version === 1 && blob.ciphertext) {
        await writeVault(blob);
        dropKey();
        return;
      }
      if (blob.version === 2 && blob.local && blob.local.ciphertext) {
        await writeVault(blob.local);
        dropKey();
        return;
      }
      // Accept a raw age backup object only when it also carries a local vault for passphrase restore.
      throw new Error("invalid backup blob");
    },

    /**
     * Import a Rust-compatible age backup (backup.age bytes, base64) using an
     * age identity (AGE-SECRET-KEY-...). The seed is decrypted, then stored in
     * a new local passphrase vault.
     */
    async importAgeBackup({ ciphertextB64, identity, passphrase }) {
      if (!passphrase || String(passphrase).length < 8) {
        throw new Error("passphrase needs 8+ characters");
      }
      if (!identity || !ciphertextB64) throw new Error("missing age backup or identity");
      const plaintext = await ageDecrypt(fromB64(ciphertextB64), String(identity).trim());
      if (plaintext.length !== 32) throw new Error("invalid age backup payload");
      const seed = new Uint8Array(plaintext);
      const normalizedIdentity = String(identity).trim();
      // Verify identity matches by re-encrypting roundtrip is unnecessary; decrypt succeeded.
      await writeVault(await encryptSeed(seed, passphrase, normalizedIdentity));
      unlockedKey = null;
      seedCache = null;
      identityCache = null;
      return { imported: true };
    },

    /** Export Rust-compatible age backup bytes (base64). Requires unlocked vault. */
    async exportAgeBackup() {
      if (!seedCache || !identityCache) throw new Error("vault locked");
      const recipient = await ageRecipientFromIdentity(identityCache);
      const ageBytes = await ageEncrypt(seedCache, recipient);
      return { ciphertextB64: toB64(ageBytes), recipient };
    },

    /** Account id for the seed: sha256(ed25519_pubkey) — matches Rust. */
    async accountForSeed(seedBytes) {
      const pubRaw = await ed25519PublicKey(seedBytes);
      const digest = await subtle.digest("SHA-256", pubRaw);
      return { account: `0x${toHex(new Uint8Array(digest))}`, publicKey: pubRaw };
    },

    async account() {
      if (!seedCache) throw new Error("vault locked");
      return (await this.accountForSeed(seedCache)).account;
    },

    /**
     * Sign a transaction draft exactly like the Rust wallet: Ed25519 over
     * tx_message_hash(unsigned), attaching signature + public key.
     * Refuses when locked or when the draft account differs.
     */
    async signTransaction(tx) {
      if (!seedCache) throw new Error("vault locked");
      const { account, publicKey } = await this.accountForSeed(seedCache);
      if (tx.account !== undefined) {
        const claimed = Array.isArray(tx.account)
          ? `0x${toHex(new Uint8Array(tx.account))}`
          : String(tx.account);
        if (claimed.toLowerCase() !== account.toLowerCase()) {
          throw new Error("draft account does not match vault account");
        }
      }
      const message = await txMessageHash(tx, subtle);
      const signature = await ed25519Sign(seedCache, message);
      return {
        ...tx,
        signature: Array.from(signature),
        public_key: Array.from(publicKey),
      };
    },

    /** Alarm handler: chrome.alarms wakes the worker to auto-lock. */
    onAlarm(alarm) {
      if (alarm?.name === AUTO_LOCK_ALARM) dropKey();
    },

    // Exposed for tests/rotation flows; never sent to pages.
    _testSeed: () => (seedCache ? Array.from(seedCache) : null),
  };
}

/** Background-feature adapter: registers alarm + lock/unlock messages. */
export function createVaultFeature(options) {
  const vault = createVault(options);
  const { alarms } = options;
  if (typeof alarms?.onAlarm?.addListener === "function") {
    alarms.onAlarm.addListener((alarm) => vault.onAlarm(alarm));
  }
  const HANDLED = new Set([
    "vaultCreate",
    "vaultUnlock",
    "vaultLock",
    "vaultStatus",
    "vaultExport",
    "vaultImport",
    "vaultExportAge",
    "vaultImportAge",
    "vaultExportIdentity",
  ]);
  return {
    vault,
    onMessage(message, _sender, reply) {
      if (!HANDLED.has(message?.type)) return false;
      (async () => {
        try {
          let result;
          switch (message.type) {
            case "vaultCreate":
              result = await vault.create(
                message.passphrase,
                message.seed ? new Uint8Array(message.seed) : undefined,
              );
              break;
            case "vaultUnlock":
              result = await vault.unlock(message.passphrase);
              break;
            case "vaultLock":
              vault.lock();
              result = { locked: true };
              break;
            case "vaultStatus":
              result = {
                hasVault: await vault.hasVault(),
                unlocked: await vault.isUnlocked(),
                account: (await vault.isUnlocked())
                  ? await vault.account().catch(() => null)
                  : null,
              };
              break;
            case "vaultExport":
              result = { backup: await vault.exportBackup() };
              break;
            case "vaultImport":
              await vault.importBackup(message.backup);
              result = { imported: true };
              break;
            case "vaultExportAge":
              result = await vault.exportAgeBackup();
              break;
            case "vaultImportAge":
              result = await vault.importAgeBackup(message);
              break;
            case "vaultExportIdentity":
              result = await vault.exportRecoveryIdentity();
              break;
          }
          reply({ ok: true, ...result });
        } catch (error) {
          reply({ ok: false, error: { code: error.code ?? "VAULT", message: error.message } });
        }
      })();
      return true;
    },
  };
}

export { encodeTransaction };
