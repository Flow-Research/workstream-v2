// Compact Ed25519 (RFC 8032) over BigInt — used when WebCrypto Ed25519
// seed import is unavailable (Node's experimental WebCrypto rejects it;
// Chrome accepts it, and the vault prefers WebCrypto there). Pure JS here
// keeps the signing path byte-identical everywhere and dependency-free.
// Verified against RFC 8032 test vectors in tests/unit/vault.test.js.

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
function powMod(base, exp) {
  let result = 1n;
  let b = base % P;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}
const D = mod(-121665n * inv(121666n));
const I = powMod(2n, (P - 1n) / 4n);

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}
function inv(a) {
  let x = mod(a);
  let b = P - 2n;
  let result = 1n;
  while (b > 0n) {
    if (b & 1n) result = (result * x) % P;
    x = (x * x) % P;
    b >>= 1n;
  }
  return result;
}
function sha512(bytes) {
  // SHA-512 via WebCrypto when present (service worker + Node 19+), else
  // the caller must have provided it. Both supported runtimes have it.
  return globalThis.crypto.subtle.digest("SHA-512", bytes);
}

function decodeIntLE(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}
function encodeIntLE(value, length) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = 0; i < length; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
function encodePoint([x, y]) {
  // Little-endian y with the sign of x in the top bit (RFC 8032 §5.1.2).
  return encodeIntLE(y | ((x & 1n) << 255n), 32);
}
function decodePoint(bytes) {
  const v = decodeIntLE(bytes);
  const sign = (v >> 255n) & 1n;
  const y = v & ((1n << 255n) - 1n);
  const x = recoverX(y, sign);
  return [x, y];
}
function recoverX(y, sign) {
  const xx = ((y * y - 1n) * inv(D * y * y + 1n)) % P;
  let x = powMod(xx, (P + 3n) / 8n);
  if ((x * x - xx + P) % P !== 0n) x = (x * I) % P;
  if ((x * x - xx + P) % P !== 0n) throw new Error("invalid point");
  if ((x & 1n) !== sign) x = P - x;
  return x;
}
function addPoints([x1, y1], [x2, y2]) {
  // Affine Edwards addition: x3=(x1y2+x2y1)/(1+d·x1x2y1y2),
  // y3=(y1y2+x1x2)/(1−d·x1x2y1y2).
  const t = mod(D * x1 * x2 * y1 * y2);
  const x3 = mod((x1 * y2 + x2 * y1) * inv(1n + t));
  const y3 = mod((y1 * y2 + x1 * x2) * inv(1n - t));
  return [x3, y3];
}
function mulPoint(point, scalar) {
  let result = [0n, 1n];
  let addend = point;
  let n = scalar;
  while (n > 0n) {
    if (n & 1n) result = addPoints(result, addend);
    addend = addPoints(addend, addend);
    n >>= 1n;
  }
  return result;
}
const B = (() => {
  const y = (4n * inv(5n)) % P;
  return [recoverX(y, 0n), y];
})();

async function hashToInt(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    buf.set(part, off);
    off += part.length;
  }
  const digest = new Uint8Array(await sha512(buf));
  return { bytes: digest, int: decodeIntLE(digest) };
}

/** Public key (32 bytes) for a 32-byte seed, per RFC 8032. */
export async function ed25519PublicKey(seed) {
  const h = new Uint8Array(await sha512(seed));
  const a = clamp(h.slice(0, 32));
  return encodePoint(mulPoint(B, a));
}

function clamp(bytes) {
  const b = Uint8Array.from(bytes);
  b[0] &= 248;
  b[31] &= 63;
  b[31] |= 64;
  return decodeIntLE(b);
}

/** Deterministic Ed25519 signature (64 bytes) for seed + message. */
export async function ed25519Sign(seed, message) {
  const h = new Uint8Array(await sha512(seed));
  const a = clamp(h.slice(0, 32));
  const prefix = h.slice(32, 64);
  const pub = encodePoint(mulPoint(B, a));
  const rHash = await hashToInt(prefix, message);
  const r = rHash.int % L;
  const R = encodePoint(mulPoint(B, r));
  const kHash = await hashToInt(R, pub, message);
  const k = kHash.int % L;
  const s = (r + k * a) % L;
  const out = new Uint8Array(64);
  out.set(R, 0);
  out.set(encodeIntLE(s, 32), 32);
  return out;
}

/** Verify a signature (used by tests to prove our own output). */
export async function ed25519Verify(publicKey, message, signature) {
  if (signature.length !== 64 || publicKey.length !== 32) return false;
  const A = decodePoint(publicKey);
  const R = decodePoint(signature.slice(0, 32));
  const s = decodeIntLE(signature.slice(32)) % L;
  const kHash = await hashToInt(signature.slice(0, 32), publicKey, message);
  const k = kHash.int % L;
  const left = mulPoint(B, s);
  const right = addPoints(R, mulPoint(A, k));
  return encodePoint(left).join(",") === encodePoint(right).join(",");
}
