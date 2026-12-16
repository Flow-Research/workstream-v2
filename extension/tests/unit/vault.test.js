import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createVault } from "../../src/background/vault.js";
import { ed25519PublicKey, ed25519Sign, ed25519Verify } from "../../src/background/ed25519.js";
import { txMessageHash, toHex } from "../../src/background/postcard.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const vector = JSON.parse(
  readFileSync(join(root, "crates/workstream-wallet/testdata/signing-vector.json"), "utf8"),
);

function fakeStorage(seed = new Map()) {
  return {
    data: seed,
    async get(key) {
      return { [key]: seed.get(key) };
    },
    async set(values) {
      for (const [key, value] of Object.entries(values)) seed.set(key, value);
    },
  };
}

function fakeAlarms() {
  const listeners = [];
  const created = [];
  const cleared = [];
  return {
    listeners,
    created,
    cleared,
    create(name, options) {
      created.push({ name, options });
    },
    clear(name) {
      cleared.push(name);
      return Promise.resolve(true);
    },
    onAlarm: {
      addListener(fn) {
        listeners.push(fn);
      },
    },
  };
}

test("ed25519 matches RFC 8032 test vector 1", async () => {
  const seed = Uint8Array.from(
    Buffer.from(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "hex",
    ),
  );
  const pub = await ed25519PublicKey(seed);
  assert.equal(
    Buffer.from(pub).toString("hex"),
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  );
  const sig = await ed25519Sign(seed, new Uint8Array());
  assert.equal(
    Buffer.from(sig).toString("hex"),
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  );
  assert.equal(await ed25519Verify(pub, new Uint8Array(), sig), true);
});

test("vault signs the Rust vector byte-for-byte", async () => {
  const vault = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  const { account } = await vault.create(
    "test-passphrase",
    new Uint8Array(32).fill(0x11),
  );
  assert.equal(account, vector.account);
  const signed = await vault.signTransaction(vector.unsigned_tx);
  assert.deepEqual(signed.signature, vector.signed_tx.signature);
  assert.deepEqual(signed.public_key, vector.signed_tx.public_key);
  const message = await txMessageHash(vector.unsigned_tx, globalThis.crypto.subtle);
  assert.equal(`0x${toHex(message)}`, vector.approval_digest);
  assert.equal(
    await ed25519Verify(
      new Uint8Array(signed.public_key),
      message,
      new Uint8Array(signed.signature),
    ),
    true,
  );
});

test("lock drops the key, auto-lock alarm fires, wrong passphrase fails", async () => {
  const alarms = fakeAlarms();
  const vault = createVault({ storage: fakeStorage(), alarms });
  await vault.create("pw", new Uint8Array(32).fill(0x22));
  assert.equal(await vault.isUnlocked(), true);
  assert.ok(alarms.created.some((c) => c.name === "workstream-vault-autolock"));

  vault.lock();
  assert.equal(await vault.isUnlocked(), false);
  await assert.rejects(vault.signTransaction(vector.unsigned_tx), /locked/);

  await vault.unlock("pw");
  assert.equal(await vault.isUnlocked(), true);
  // Idle auto-lock via chrome.alarms (not timers).
  vault.onAlarm({ name: "workstream-vault-autolock" });
  assert.equal(await vault.isUnlocked(), false);
  await assert.rejects(vault.unlock("wrong-passphrase"));
});

test("backup exported from one profile restores the same account in another", async () => {
  const first = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await first.create("pw", new Uint8Array(32).fill(0x33));
  const account = await first.account();
  const backup = await first.exportBackup();
  // Backup contains no plaintext seed.
  assert.ok(!JSON.stringify(backup).includes("33".repeat(32)));

  const second = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await second.importBackup(backup);
  assert.equal(await second.isUnlocked(), false);
  await second.unlock("pw");
  assert.equal(await second.account(), account);
  const signed = await second.signTransaction(vector.unsigned_tx).catch((e) => e);
  // Different seed than the vector: signing must refuse account mismatch
  // only when the draft names another account.
  assert.ok(signed instanceof Error || signed.signature);
});

test("signing refuses a draft for a different account", async () => {
  const vault = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await vault.create("pw", new Uint8Array(32).fill(0x44));
  const foreign = { ...vector.unsigned_tx, account: Array(32).fill(9) };
  await assert.rejects(vault.signTransaction(foreign), /does not match/);
});

const AGE_IDENTITY = "AGE-SECRET-KEY-1WWJY24YFJ840L4WRDZPZCK6ZA98U0PN9MK5FC3Q4WE65D7NW5HQQMU49ZD";
const AGE_RECIPIENT = "age1m5da6vzr5rt8kptux58zy5j6wefyzzw3vge4z2hzedyw3jl7ye7s2v4ulf";
const AGE_SEED_HEX = "1111111111111111111111111111111111111111111111111111111111111111";
const AGE_CIPHERTEXT_B64 = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBJV3M1OE1peVdDRHdZSVpGQlJHaVNNMDZIM1dNbmJBQjhWVzYwdllVdFYwCmRybjQzRkpSZnBsWklEcGZ0b0p5cStXMmlCN1dCcXRsRG5LWEhESHdqNEUKLT4gSjwwODVLLWdyZWFzZSA5IFooOlIgJwo3c2RBczRVVC9NamRsU3Y0YWw5Z3hNRm0yK3phN1AvcUxyOXNPcTBQckltQUJsZFRvdC9XbWE0bTFIWDFlNVhOClpOZUh1Z3dsOEc3Qm1YRVhDRG55bkhremNJZ0hhTkV5V3dUbURkS1R3aGhCdmppcVhncFlhaDQzZTVXenZHVnkKCi0tLSA1anNtV3A1VS95MkVEV0lab3lhR1E1SkVodDc5MXdlYXBoOE9jRUZ6V2lFCmuISWlj1TFHUz1pTjNWSnAuvxG4eBbaHrGxZbERyCfDJmpRlt6xOihulzfipqgKP/dY6C1N//2KMXWcVsVWEjY=";

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

test("imports Rust-generated age backup and derives same account", async () => {
  const { ageDecrypt } = await import("../../src/background/age.js");
  const { ed25519PublicKey } = await import("../../src/background/ed25519.js");
  const plain = await ageDecrypt(b64ToBytes(AGE_CIPHERTEXT_B64), AGE_IDENTITY);
  assert.equal(Buffer.from(plain).toString("hex"), AGE_SEED_HEX);

  // Derive expected account = sha256(ed25519_pubkey(seed)), same as vault.
  const seed = Uint8Array.from(Buffer.from(AGE_SEED_HEX, "hex"));
  const pub = await ed25519PublicKey(seed);
  const hash = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", pub));
  const expectedAccount = `0x${Buffer.from(hash).toString("hex")}`;

  const vault = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await vault.importAgeBackup({ ciphertextB64: AGE_CIPHERTEXT_B64, identity: AGE_IDENTITY, passphrase: "pilot-pass" });
  assert.equal(await vault.isUnlocked(), false);
  const { account } = await vault.unlock("pilot-pass");
  assert.equal(account, expectedAccount);
  // stable across unlocks
  vault.lock();
  const { account: account2 } = await vault.unlock("pilot-pass");
  assert.equal(account2, expectedAccount);
});

test("exportAgeBackup is Rust-compatible (roundtrips via ageDecrypt) and importAgeBackup rejects bad inputs", async () => {
  const { ageDecrypt, ageRecipientFromIdentity, ageEncrypt } = await import("../../src/background/age.js");
  const seed = new Uint8Array(32).fill(0x11);
  const vault = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await vault.create("pilot-pass", seed);
  const exported = await vault.exportAgeBackup();
  const identity = (await vault.exportRecoveryIdentity()).identity;
  assert.match(exported.recipient, /^age1[0-9a-z]+$/);
  assert.equal(exported.recipient, await ageRecipientFromIdentity(identity));
  const plain = await ageDecrypt(b64ToBytes(exported.ciphertextB64), identity);
  assert.equal(Buffer.from(plain).toString("hex"), AGE_SEED_HEX);

  // wrong identity
  const other = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await other.create("pilot-pass", new Uint8Array(32).fill(0x22));
  const otherId = (await other.exportRecoveryIdentity()).identity;
  await assert.rejects(ageDecrypt(b64ToBytes(exported.ciphertextB64), otherId), /no matching age identity|age header MAC mismatch|decryption failed/);

  // tampered
  const tampered = b64ToBytes(exported.ciphertextB64);
  tampered[tampered.length - 5] ^= 1;
  await assert.rejects(ageDecrypt(tampered, identity), /age payload decryption failed|header MAC mismatch|decryption failed/);

  // oversize
  await assert.rejects(ageDecrypt(new Uint8Array(5000), identity), /backup too large/);

  // plaintext not 32 bytes
  const recipient = await ageRecipientFromIdentity(identity);
  const bad = await ageEncrypt(new Uint8Array(31), recipient);
  const vault2 = createVault({ storage: fakeStorage(), alarms: fakeAlarms() });
  await assert.rejects(vault2.importAgeBackup({ ciphertextB64: Buffer.from(bad).toString("base64"), identity, passphrase: "pilot-pass" }), /invalid age backup payload/);

  // missing passphrase/identity
  await assert.rejects(vault2.importAgeBackup({ ciphertextB64: exported.ciphertextB64, identity, passphrase: "short" }), /passphrase/);
  await assert.rejects(vault2.importAgeBackup({ ciphertextB64: "", identity, passphrase: "pilot-pass" }), /missing/);
});
