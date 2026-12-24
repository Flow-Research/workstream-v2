// Minimal ChaCha20-Poly1305 AEAD (RFC 8439), dependency-free.
// age 0.12 STREAM and X25519 file-key wrapping use this AEAD with a 12-byte
// nonce and empty AAD. Kept in the service worker only; no key material is
// exposed to pages or the UI.

const ROTATIONS = [16, 12, 8, 7];

const u32 = (x) => x >>> 0;
const rotl = (x, n) => u32((x << n) | (x >>> (32 - n)));

function quarterRound(s, a, b, c, d) {
  s[a] = u32(s[a] + s[b]);
  s[d] = rotl(s[d] ^ s[a], ROTATIONS[0]);
  s[c] = u32(s[c] + s[d]);
  s[b] = rotl(s[b] ^ s[c], ROTATIONS[1]);
  s[a] = u32(s[a] + s[b]);
  s[d] = rotl(s[d] ^ s[a], ROTATIONS[2]);
  s[c] = u32(s[c] + s[d]);
  s[b] = rotl(s[b] ^ s[c], ROTATIONS[3]);
}

function chacha20Block(key, counter, nonce) {
  const keyView = new DataView(key.buffer, key.byteOffset, 32);
  const nonceView = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const state = [
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    keyView.getUint32(0, true), keyView.getUint32(4, true),
    keyView.getUint32(8, true), keyView.getUint32(12, true),
    keyView.getUint32(16, true), keyView.getUint32(20, true),
    keyView.getUint32(24, true), keyView.getUint32(28, true),
    u32(counter),
    nonceView.getUint32(0, true), nonceView.getUint32(4, true),
    nonceView.getUint32(8, true),
  ];
  const working = state.slice();
  const qr = (a, b, c, d) => quarterRound(working, a, b, c, d);
  for (let round = 0; round < 10; round += 1) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 16; i += 1) view.setUint32(i * 4, u32(working[i] + state[i]), true);
  return out;
}

const PRIME1305 = (1n << 130n) - 5n;

function poly1305(message, key) {
  const kv = new DataView(key.buffer, key.byteOffset, 16);
  const sv = new DataView(key.buffer, key.byteOffset + 16, 16);
  const rBytes = key.slice(0, 16);
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const rv = new DataView(rBytes.buffer, rBytes.byteOffset, 16);
  const r = BigInt(rv.getUint32(0, true))
    | (BigInt(rv.getUint32(4, true)) << 32n)
    | (BigInt(rv.getUint32(8, true)) << 64n)
    | (BigInt(rv.getUint32(12, true)) << 96n);
  const s = BigInt(sv.getUint32(0, true))
    | (BigInt(sv.getUint32(4, true)) << 32n)
    | (BigInt(sv.getUint32(8, true)) << 64n)
    | (BigInt(sv.getUint32(12, true)) << 96n);
  let h = 0n;
  for (let offset = 0; offset < message.length; offset += 16) {
    const chunk = message.subarray(offset, Math.min(offset + 16, message.length));
    let n = 0n;
    for (let i = 0; i < chunk.length; i += 1) n |= BigInt(chunk[i]) << BigInt(8 * i);
    // The extra 1 bit is appended after the final byte of every 16-byte
    // block, including full blocks (where it contributes 2^128).
    n |= 1n << BigInt(8 * chunk.length);
    h = ((h + n) * r) % PRIME1305;
  }
  const tag = (h + s) & 0xffffffffffffffffffffffffffffffffn;
  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 4; i += 1) ov.setUint32(i * 4, Number((tag >> BigInt(32 * i)) & 0xffffffffn), true);
  return out;
}

function cryptoStream(key, nonce, input) {
  const output = new Uint8Array(input.length);
  let offset = 0;
  // AEAD starts the encryption keystream at block counter 1; counter 0 is
  // reserved for deriving the one-time Poly1305 key.
  let counter = 1;
  while (offset < input.length) {
    const block = chacha20Block(key, counter, nonce);
    const n = Math.min(64, input.length - offset);
    for (let i = 0; i < n; i += 1) output[offset + i] = input[offset + i] ^ block[i];
    offset += n;
    counter += 1;
  }
  return output;
}

function tagFor(key, nonce, ciphertext, aad) {
  const oneTime = chacha20Block(key, 0, nonce);
  const paddedAad = Math.ceil(aad.length / 16) * 16;
  const paddedCipher = Math.ceil(ciphertext.length / 16) * 16;
  const macInput = new Uint8Array(paddedAad + paddedCipher + 16);
  macInput.set(aad, 0);
  macInput.set(ciphertext, paddedAad);
  const lengths = new DataView(macInput.buffer, macInput.byteOffset + paddedAad + paddedCipher, 16);
  // RFC 8439: lengths are 64-bit little-endian integers.
  lengths.setUint32(0, aad.length >>> 0, true);
  lengths.setUint32(4, Math.floor(aad.length / 0x100000000) >>> 0, true);
  lengths.setUint32(8, ciphertext.length >>> 0, true);
  lengths.setUint32(12, Math.floor(ciphertext.length / 0x100000000) >>> 0, true);
  return poly1305(macInput, oneTime.subarray(0, 32));
}

export function chacha20poly1305Encrypt(key, nonce, plaintext, aad = new Uint8Array()) {
  if (key.length !== 32 || nonce.length !== 12) throw new Error("invalid ChaCha20-Poly1305 parameters");
  const ciphertext = cryptoStream(key, nonce, plaintext);
  const tag = tagFor(key, nonce, ciphertext, aad);
  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext, 0);
  out.set(tag, ciphertext.length);
  return out;
}

export function chacha20poly1305Decrypt(key, nonce, sealed, aad = new Uint8Array()) {
  if (sealed.length < 16 || key.length !== 32 || nonce.length !== 12) return null;
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const expected = tagFor(key, nonce, ciphertext, aad);
  let diff = 0;
  for (let i = 0; i < 16; i += 1) diff |= expected[i] ^ sealed[sealed.length - 16 + i];
  if (diff !== 0) return null;
  return cryptoStream(key, nonce, ciphertext);
}
