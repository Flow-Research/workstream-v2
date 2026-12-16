// Minimal age-encryption.org/v1 X25519 implementation (decrypt/encrypt).
// Compatible with Rust `age` crate 0.12.1 as used by workstream-wallet:
//   encrypt(recipient, plaintext) / decrypt(identity, ciphertext).
//
// Scope: X25519 stanza only, binary (non-armored) format, empty AAD, STREAM
// payload. This is enough for 32-byte seed backups. Unknown stanzas are
// ignored during decryption (grease-compatible).

import { chacha20poly1305Encrypt, chacha20poly1305Decrypt } from "./chacha20poly1305.js";

const subtle = globalThis.crypto.subtle;
const MAGIC = "age-encryption.org/v1\n";
const X25519_TAG = "X25519";
const X25519_INFO = new TextEncoder().encode("age-encryption.org/v1/X25519");
const HEADER_INFO = new TextEncoder().encode("header");
const PAYLOAD_INFO = new TextEncoder().encode("payload");
const SECRET_HRP = "age-secret-key-";
const PUB_HRP = "age";

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function eqBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

// --- base64 (standard, no padding, canonical) ---
function b64encode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/=+$/g, "");
}

function b64decode(str) {
  if (!/^[A-Za-z0-9+/]*$/.test(str)) throw new Error("invalid base64");
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  // canonical: re-encoding must match (no trailing bits / non-canonical chars)
  if (b64encode(out) !== str) throw new Error("non-canonical base64");
  return out;
}

// --- bech32 (BIP-0173 charset, no length limit; used by age keys) ---
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CHARSET_REV = (() => {
  const m = new Map();
  for (let i = 0; i < CHARSET.length; i += 1) m.set(CHARSET[i], i);
  return m;
})();

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function bech32CreateChecksum(hrp, data) {
  const values = hrpExpand(hrp).concat(data).concat([0, 0, 0, 0, 0, 0]);
  const mod = bech32Polymod(values) ^ 1;
  const ret = [];
  for (let p = 0; p < 6; p += 1) ret.push((mod >>> (5 * (5 - p))) & 31);
  return ret;
}

function bech32VerifyChecksum(hrp, data) {
  return bech32Polymod(hrpExpand(hrp).concat(data)) === 1;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || (value >> fromBits) !== 0) throw new Error("invalid bech32 data");
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else {
    if (bits >= fromBits) throw new Error("excess padding");
    if (((acc << (toBits - bits)) & maxv) !== 0) throw new Error("non-zero padding");
  }
  return out;
}

function bech32Encode(hrp, bytes) {
  const data = convertBits(Array.from(bytes), 8, 5, true);
  const combined = data.concat(bech32CreateChecksum(hrp, data));
  return hrp + "1" + combined.map((d) => CHARSET[d]).join("");
}

function bech32Decode(str) {
  const lower = str.toLowerCase();
  const upper = str.toUpperCase();
  if (str !== lower && str !== upper) throw new Error("mixed-case bech32 string");
  const s = lower;
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) throw new Error("invalid bech32 string");
  const hrp = s.slice(0, pos);
  const data = [];
  for (let i = pos + 1; i < s.length; i += 1) {
    const v = CHARSET_REV.get(s[i]);
    if (v === undefined) throw new Error("invalid bech32 character");
    data.push(v);
  }
  if (!bech32VerifyChecksum(hrp, data)) throw new Error("invalid bech32 checksum");
  const words = data.slice(0, -6);
  const bytes = new Uint8Array(convertBits(words, 5, 8, false));
  return { hrp, bytes };
}

export function encodeAgeSecretKey(secretBytes) {
  if (secretBytes.length !== 32) throw new Error("invalid x25519 secret length");
  return bech32Encode(SECRET_HRP, secretBytes).toUpperCase();
}

export function decodeAgeSecretKey(str) {
  const { hrp, bytes } = bech32Decode(String(str).trim());
  if (hrp !== SECRET_HRP) throw new Error("incorrect identity HRP");
  if (bytes.length !== 32) throw new Error("incorrect identity length");
  return bytes;
}

export function encodeAgeRecipient(publicBytes) {
  if (publicBytes.length !== 32) throw new Error("invalid x25519 public length");
  return bech32Encode(PUB_HRP, publicBytes).toLowerCase();
}

export function decodeAgeRecipient(str) {
  const { hrp, bytes } = bech32Decode(String(str).trim());
  if (hrp !== PUB_HRP) throw new Error("incorrect recipient HRP");
  if (bytes.length !== 32) throw new Error("incorrect recipient length");
  return bytes;
}

async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

async function hmacSha256(keyBytes, data) {
  const key = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", key, data));
}

async function x25519Generate() {
  const kp = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  // PKCS8 for X25519 in WebCrypto is 48 bytes: 16-byte prefix + 32-byte key.
  const secret = pkcs8.slice(pkcs8.length - 32);
  const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
  const publicKey = spki.slice(spki.length - 32);
  return { secret, publicKey };
}

async function x25519PublicFromSecret(secret) {
  // WebCrypto can't directly derive public from raw X25519 secret; import as PKCS8 and export public.
  // PKCS8 prefix for X25519 (RFC 8410): 302e020100300506032b656e04220420
  const prefix = Uint8Array.from([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
  ]);
  const pkcs8 = concat(prefix, secret);
  const privateKey = await subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, true, ["deriveBits"]);
  // Re-export to get public key via JWK is awkward; use deriveBits with self? Not supported.
  // Instead import public from the private key by exporting as JWK.
  const jwk = await subtle.exportKey("jwk", privateKey);
  // JWK x is base64url public key
  const pub = b64urlDecode(jwk.x);
  return pub;
}

function b64urlDecode(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function x25519Shared(secret, publicBytes) {
  const prefix = Uint8Array.from([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
  ]);
  const privateKey = await subtle.importKey("pkcs8", concat(prefix, secret), { name: "X25519" }, false, ["deriveBits"]);
  const publicKey = await subtle.importKey("raw", publicBytes, { name: "X25519" }, false, []);
  const bits = await subtle.deriveBits({ name: "X25519", public: publicKey }, privateKey, 256);
  return new Uint8Array(bits);
}

function isAllZero(bytes) {
  let acc = 0;
  for (const b of bytes) acc |= b;
  return acc === 0;
}

function streamNonce(counter, last) {
  const nonce = new Uint8Array(12);
  // 11-byte big-endian counter, 1-byte last flag.
  let c = counter;
  for (let i = 10; i >= 0; i -= 1) { nonce[i] = c & 0xff; c = Math.floor(c / 256); }
  nonce[11] = last ? 1 : 0;
  return nonce;
}

function streamEncrypt(payloadKey, plaintext) {
  const chunkSize = 64 * 1024;
  const chunks = [];
  let offset = 0;
  let counter = 0;
  if (plaintext.length === 0) {
    chunks.push(chacha20poly1305Encrypt(payloadKey, streamNonce(0, true), plaintext));
    return concat(...chunks);
  }
  while (offset < plaintext.length) {
    const remaining = plaintext.length - offset;
    // If remaining is exactly chunkSize, emit it as final (no empty trailing chunk).
    const isLast = remaining <= chunkSize;
    const n = isLast ? remaining : chunkSize;
    chunks.push(chacha20poly1305Encrypt(payloadKey, streamNonce(counter, isLast), plaintext.subarray(offset, offset + n)));
    offset += n;
    counter += 1;
  }
  return concat(...chunks);
}

function streamDecrypt(payloadKey, ciphertext) {
  const chunkSize = 64 * 1024;
  const out = [];
  let offset = 0;
  let counter = 0;
  while (offset < ciphertext.length) {
    const remaining = ciphertext.length - offset;
    const isFinalBySize = remaining <= chunkSize + 16;
    if (remaining < 16) throw new Error("truncated age payload");
    const n = isFinalBySize ? remaining : chunkSize + 16;
    const nonce = streamNonce(counter, isFinalBySize);
    let plain = chacha20poly1305Decrypt(payloadKey, nonce, ciphertext.subarray(offset, offset + n));
    if (!plain && isFinalBySize && remaining === chunkSize + 16) {
      // A full final chunk (multiple of 64KiB plaintext) may be encoded with
      // last flag set; if that failed, it is an error.
      throw new Error("age payload decryption failed");
    }
    if (!plain) throw new Error("age payload decryption failed");
    out.push(plain);
    offset += n;
    counter += 1;
    if (isFinalBySize) {
      if (offset !== ciphertext.length) throw new Error("trailing age payload bytes");
      return concat(...out);
    }
  }
  throw new Error("missing final age chunk");
}

function parseHeader(bytes) {
  const textEnd = bytes.indexOf(0x0a, MAGIC.length); // rough; parse properly below
  // Parse line-oriented header as ASCII/UTF-8.
  let pos = 0;
  function readLine() {
    const idx = bytes.indexOf(0x0a, pos);
    if (idx === -1) throw new Error("malformed age header");
    const line = new TextDecoder().decode(bytes.subarray(pos, idx));
    pos = idx + 1;
    return line;
  }
  const first = readLine();
  if (first + "\n" !== MAGIC.trimEnd() + "\n" && first !== "age-encryption.org/v1") {
    throw new Error("not an age file");
  }
  // age 0.12.1 may emit "age-encryption.org/v1" then maybe nothing else on same line
  // Actually MAGIC is "age-encryption.org/v1\n"
  const stanzas = [];
  let macLine = null;
  while (true) {
    const line = readLine();
    if (line.startsWith("---")) { macLine = line; break; }
    if (line.startsWith("-> ")) {
      const parts = line.slice(3).split(" ");
      const tag = parts[0];
      const args = parts.slice(1);
      // read body lines (base64 64-char wrapped, last short)
      let bodyB64 = "";
      while (true) {
        const bLine = readLine();
        // body lines are base64; next stanza or mac starts with -> or ---
        // but we already consumed the line; detect by checking if it's a stanza/mac marker.
        // Actually body lines do NOT start with -> or ---. So if it does, it's not body.
        // But we consumed it. Need to handle.
        if (bLine.startsWith("-> ") || bLine.startsWith("---")) {
          // push back by rewinding pos
          // reconstruct: find where bLine started
          // easier: step back
          pos -= new TextEncoder().encode(bLine).length + 1;
          break;
        }
        bodyB64 += bLine;
        if (bLine.length < 64) break;
      }
      const body = bodyB64.length === 0 ? new Uint8Array() : b64decode(bodyB64);
      stanzas.push({ tag, args, body });
    } else if (line === "") {
      // ignore
    } else {
      // unknown header line; be tolerant
    }
  }
  // macLine: "--- <base64>"
  const macParts = macLine.split(" ");
  if (macParts[0] !== "---" || macParts.length !== 2) throw new Error("malformed age MAC line");
  const mac = b64decode(macParts[1]);
  const headerBytes = bytes.subarray(0, pos - new TextEncoder().encode(macLine).length - 1);
  // header without MAC value, up to and including "---"
  // Reconstruct the MAC-covered bytes: everything before the space+mac, plus "---" ?
  // From age format: MAC is HMAC over `header` (the whole header encoding up to and including `---`).
  // The serialized header ends with `--- <mac>\n`.
  // So covered bytes are bytes from start to the end of "---".
  // Find "---" position.
  const headerStr = new TextDecoder().decode(bytes.subarray(0, pos));
  const macSep = headerStr.lastIndexOf("---");
  const covered = new TextEncoder().encode(headerStr.slice(0, macSep + 3));
  const rest = bytes.subarray(pos);
  return { stanzas, mac, covered, rest };
}

export async function ageDecrypt(ciphertext, identityString) {
  const bytes = ciphertext instanceof Uint8Array ? ciphertext : new Uint8Array(ciphertext);
  if (bytes.length > 4096) throw new Error("backup too large");
  const identity = decodeAgeSecretKey(identityString);
  const { stanzas, mac, covered, rest } = parseHeader(bytes);

  // Find X25519 stanza we can unwrap.
  let fileKey = null;
  for (const stanza of stanzas) {
    if (stanza.tag !== X25519_TAG) continue;
    if (stanza.args.length !== 1) continue;
    if (stanza.body.length !== 32) continue;
    let epk;
    try { epk = b64decode(stanza.args[0]); } catch { continue; }
    if (epk.length !== 32) continue;
    try {
      const shared = await x25519Shared(identity, epk);
      if (isAllZero(shared)) continue;
      // salt = epk || recipient_pk
      const recipientPk = await x25519PublicFromSecret(identity);
      const salt = concat(epk, recipientPk);
      const encKey = await hkdf(shared, salt, X25519_INFO, 32);
      const unwrapped = chacha20poly1305Decrypt(encKey, new Uint8Array(12), stanza.body);
      if (unwrapped && unwrapped.length === 16) { fileKey = unwrapped; break; }
    } catch {
      // try next stanza
    }
  }
  if (!fileKey) throw new Error("no matching age identity");

  const macKey = await hkdf(fileKey, new Uint8Array(), HEADER_INFO, 32);
  const expectedMac = await hmacSha256(macKey, covered);
  if (!eqBytes(expectedMac, mac)) throw new Error("age header MAC mismatch");

  if (rest.length < 16) throw new Error("missing age payload nonce");
  const payloadNonce = rest.subarray(0, 16);
  const payloadKey = await hkdf(fileKey, payloadNonce, PAYLOAD_INFO, 32);
  const plaintext = streamDecrypt(payloadKey, rest.subarray(16));
  return plaintext;
}

export async function ageEncrypt(plaintext, recipientString) {
  const recipient = decodeAgeRecipient(recipientString);
  const fileKey = globalThis.crypto.getRandomValues(new Uint8Array(16));

  // Ephemeral X25519 keypair
  const ephemeral = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const epkRaw = new Uint8Array(await subtle.exportKey("raw", ephemeral.publicKey));
  const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: await subtle.importKey("raw", recipient, { name: "X25519" }, false, []) }, ephemeral.privateKey, 256));
  if (isAllZero(shared)) throw new Error("x25519 shared secret is zero");

  const salt = concat(epkRaw, recipient);
  const encKey = await hkdf(shared, salt, X25519_INFO, 32);
  const wrappedKey = chacha20poly1305Encrypt(encKey, new Uint8Array(12), fileKey);

  // Header
  const stanzaLine = `-> ${X25519_TAG} ${b64encode(epkRaw)}\n`;
  const bodyLine = b64encode(wrappedKey) + "\n";
  const headerNoMac = MAGIC + stanzaLine + bodyLine + "---";
  const macKey = await hkdf(fileKey, new Uint8Array(), HEADER_INFO, 32);
  const mac = await hmacSha256(macKey, new TextEncoder().encode(headerNoMac));
  const header = headerNoMac + " " + b64encode(mac) + "\n";

  const payloadNonce = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const payloadKey = await hkdf(fileKey, payloadNonce, PAYLOAD_INFO, 32);
  const payload = streamEncrypt(payloadKey, plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext));

  return concat(new TextEncoder().encode(header), payloadNonce, payload);
}

export async function ageGenerateIdentity() {
  const { secret, publicKey } = await x25519Generate();
  return {
    identity: encodeAgeSecretKey(secret),
    recipient: encodeAgeRecipient(publicKey),
    secret,
    publicKey,
  };
}

export async function ageRecipientFromIdentity(identityString) {
  const secret = decodeAgeSecretKey(identityString);
  const publicKey = await x25519PublicFromSecret(secret);
  return encodeAgeRecipient(publicKey);
}
