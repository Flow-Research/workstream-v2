// Minimal postcard encoder for the exact shapes the signer hashes.
// Field order and varint rules mirror serde's postcard encoding of
// workstream_core::types::{Transaction, Nonce, FeeSpec, FeePayer, Action,
// ActionType} as used by `tx_message_hash` in Rust. Byte-for-byte agreement
// with the Rust vectors is pinned by tests/unit/vault.test.js against
// crates/workstream-wallet/testdata/signing-vector.json.

const ACTION_TYPES = [
  "ActorRegister",
  "ActorLink",
  "ActorGrant",
  "ActorRevoke",
  "ActorSuspend",
  "ActorReactivate",
  "ActorDeactivate",
  "ProjectCreate",
  "GuideIngest",
  "PolicyCompile",
  "PolicyApprove",
  "GuideActivate",
  "TaskCreate",
  "TaskScreen",
  "TaskRelease",
  "TaskClaim",
  "TaskStart",
  "BundlePrepare",
  "BundleAdmit",
  "SubmissionCreate",
  "CheckRun",
  "RouteSubmission",
  "ReviewLease",
  "ReviewDecide",
  "RevisionPrepare",
  "AcceptFinal",
  "AwardFulfill",
  "ReputationProject",
  "GovUpgrade",
  "GovSetSequencer",
  "GovSetParameters",
  "NoteTransfer",
  "NoteWithdraw",
  "GovExecuteUpgrade",
];

function varint(value) {
  let n = BigInt(value);
  const out = [];
  do {
    let byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n > 0n) byte |= 0x80;
    out.push(byte);
  } while (n > 0n);
  return out;
}

function bytesOf(value) {
  if (value == null) return [];
  if (value instanceof Uint8Array) return Array.from(value);
  return Array.from(value, (b) => b & 0xff);
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const clean = String(hex).replace(/^0x/, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Postcard-encode a Rust String: varint UTF-8 byte length followed by bytes. */
export function encodeString(value) {
  const bytes = Array.from(new TextEncoder().encode(String(value)));
  return new Uint8Array([...varint(bytes.length), ...bytes]);
}

/** Postcard-encode a Transaction in serde field order (signature/public_key as given). */
export function encodeTransaction(tx) {
  const out = [];
  out.push(...varint(tx.chain_id ?? 0));
  out.push(...bytesOf(tx.account));
  const nonce = tx.nonce ?? {};
  out.push(...varint(nonce.key_id ?? 0));
  out.push(...varint(nonce.seq ?? 0));
  const actions = tx.actions ?? [];
  out.push(...varint(actions.length));
  for (const action of actions) {
    const idx = ACTION_TYPES.indexOf(action.action_type);
    if (idx < 0) throw new Error(`unknown action_type: ${action.action_type}`);
    out.push(...varint(idx));
    const payload = bytesOf(action.payload);
    out.push(...varint(payload.length));
    out.push(...payload);
  }
  const fee = tx.fee ?? {};
  const payer = fee.payer ?? "Self_";
  if (payer === "Self_" || payer?.Self_ !== undefined) {
    out.push(0);
  } else if (payer?.Paymaster !== undefined) {
    out.push(1);
    out.push(...bytesOf(payer.Paymaster));
  } else {
    throw new Error("unknown fee payer");
  }
  out.push(...varint(fee.asset_id ?? 0));
  out.push(...varint(fee.max_fee ?? 0));
  const auth = bytesOf(tx.auth);
  out.push(...varint(auth.length));
  out.push(...auth);
  for (const field of [tx.signature, tx.public_key]) {
    if (field == null) {
      out.push(0);
    } else {
      out.push(1);
      const b = bytesOf(field);
      out.push(...varint(b.length));
      out.push(...b);
    }
  }
  return new Uint8Array(out);
}

/** The canonical signing message: sha256("WS:v1:tx:" || postcard(unsigned)). */
export async function txMessageHash(tx, subtle) {
  const unsigned = { ...tx, signature: null, public_key: null };
  const body = encodeTransaction(unsigned);
  const input = new Uint8Array(9 + body.length);
  input.set(new TextEncoder().encode("WS:v1:tx:"), 0);
  input.set(body, 9);
  const digest = await subtle.digest("SHA-256", input);
  return new Uint8Array(digest);
}

export { ACTION_TYPES, bytesOf, fromHex, toHex };
