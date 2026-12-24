import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeString } from "../../src/background/postcard.js";

const bytes = (value) => Array.from(encodeString(value));

test("encodeString emits postcard String bytes (varint byte length + UTF-8)", () => {
  // Empty string and the ProjectCreate title used by the localnet E2E.
  assert.deepEqual(bytes(""), [0]);
  assert.deepEqual(bytes("e2e-fixture"), [
    11,
    ...Array.from(new TextEncoder().encode("e2e-fixture")),
  ]);
  // Length is the UTF-8 byte count, not the JS character count.
  assert.deepEqual(bytes("€"), [3, 0xe2, 0x82, 0xac]);
  // Lengths >= 128 use postcard's multi-byte varint form.
  const long = bytes("a".repeat(128));
  assert.deepEqual(long.slice(0, 2), [0x80, 0x01]);
  assert.equal(long.length, 130);
});
