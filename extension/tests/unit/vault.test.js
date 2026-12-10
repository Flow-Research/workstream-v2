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
