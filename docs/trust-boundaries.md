# Chain ownership, receipt states and trust boundaries (#118)

Decision record for the connected runtime. It freezes the meaning of
every acknowledgement a client can observe, assigns each status an
authoritative producer and durability guarantee, and maps which
component may attest to what. `docs/receipt-contract.md` is the short
form; this document is the complete record.

## Actors and ownership

| Actor | Owns | May attest | Must never |
|---|---|---|---|
| Wallet (client) | Signing key, nonce lane, action bytes | (nothing — produces signed bytes only) | Share keys/witnesses; re-sign changed bytes under an approved digest |
| Sequencer writer (single owner) | Admission journal, mempool order, block production, DA publication intent | `Pending` → `Published`/`Rejected` journal transitions | Claim verification; publish divergent bytes under a recorded key |
| Proof worker | Proof jobs (durable queue), witness custody during proving | Proof bundle for a commitment | See signing keys; mark transactions verified |
| Archive / DA (object store) | Immutable published block bytes by content/commitment key | Existence of exact bytes at a key | Certify block validity; accept conflicting overwrites |
| Verifier (node) | Verified tip, state root, checkpoint | `Verified` (header continuity + guest + proof + transition) | Trust producer-local state; advance on invalid proofs |
| Indexer / projections | Derived read models + cursor | Nothing authoritative (lagging read hint only) | Authorize actions; present lagging reads as definitive empties |

## Receipt states: producer and durability

| Status | Authoritative producer | Durability guarantee | Meaning |
|---|---|---|---|
| `Unknown` | Receipt service (journal lookup) | None — absence at the disclosed lookup height only | No record exists; never infer rejection |
| `Pending` | Writer journal `admit()` | Signed bytes + ID committed to SQLite (`synchronous=EXTRA`) **before** acknowledgement; survives writer crash | Durably admitted, awaiting inclusion |
| `Published` | Writer journal `finish()` in the local-commit transaction | Block bytes + DA ref + checkpoint committed atomically; publication row reconciled against the pre-recorded intent | Included in a published block at `height` |
| `Rejected` | Journal `finish()` (execution-drop) or admission validation | Terminal, stable reason + stage; transient failures stay `Pending` | Deterministically excluded; retry of identical signed bytes returns the same outcome, never a second admission |
| `Verified` | Independent verifier (node) | Height + state root + inclusion checkpointed together after proof verification | Header continuity, scheduled guest and transition all accepted |

Acknowledgement rules:
- `Pending` is emitted only after the journal insert commits (the byte
  order is validate → persist → enqueue → ack).
- `Published` requires the publication intent recorded before the DA
  write to match the committed block byte-for-byte; any divergence is a
  determinism failure, never a silent rebind.
- `Verified` is reported by the verifier's accepted set and the writer
  status separately (`workstream.node.getReceipt`); a projection row can
  never promote a receipt.

## Sequence: success

```mermaid
sequenceDiagram
  participant W as Wallet
  participant S as Sequencer/writer journal
  participant P as Proof worker
  participant A as Archive (DA)
  participant V as Verifier (node)
  participant I as Indexer projection
  W->>S: Signed transaction (chain, account, nonce, actions)
  S->>S: validate + persist Pending (same txn bytes)
  S-->>W: Pending receipt (tx_hash)
  S->>P: Candidate transition + commitment + witness
  P-->>S: Proof bundle bound to commitment
  S->>S: record_publication(block) [durable intent]
  S->>A: Put immutable block under commitment key
  A-->>S: accepted
  S->>S: commit + finish(): Published@height (one transaction)
  V->>A: Fetch exact bytes by key
  V->>V: Verify parent/guest/proof, apply, checkpoint
  V->>I: Verified block + state root
  I-->>W: Verified receipt reads (lag reported separately)
```

## Sequence: rejection

```mermaid
sequenceDiagram
  participant W as Wallet
  participant S as Sequencer/writer journal
  W->>S: Malformed / wrong-chain / unauthenticated bytes
  alt Admission rejection
    S-->>W: Validation error (no journal record, no ID claimed)
  else Execution rejection (fails STF at its height)
    S->>S: candidate dropped deterministically at build
    S-->>W: Rejected@height (stable reason, same on replay)
  else Transient failure (worker/DA down)
    S-->>W: stays Pending; retried with same identity
  end
```

## Sequence: interrupted publication

Crash windows and their recovery (all covered by
`scripts/test-connected-runtime.py` crash-point drills):

| Crash point | State on restart | Recovery |
|---|---|---|
| `admission` (after journal insert, before ack) | `Pending` row exists | Client retry with identical bytes returns the same `Pending` receipt; no duplicate |
| `da-accepted` (after DA accept, before local commit) | Publication intent recorded; block may exist in archive | Replay rebuilds the identical candidate, commitment key and bytes; DA conditional write accepts identical retry, rejects divergent bytes |
| `local-commit` (after `finish()`) | `Published@height` + checkpoint committed atomically | Restart restores tip + checkpoint; duplicate submission resolves to the same receipt |
| Mid-proof worker kill | Witness retained in job DB, attempts counted | Restarted worker reclaims the job; completion binds chain+guest+commitment |

## Chain binding, replay, capability scope, policy version

- **Chain binding:** every signed transaction carries `chain_id`; the
  journal refuses wrong-chain admissions, and fork schedules pin the
  guest hash per height. The verifier selects the guest by schedule at
  the candidate height, never by producer claim.
- **Replay:** nonce lanes are per-account; the mempool seen-set plus the
  journal's unique-ID constraint make identical retries idempotent
  (same receipt), and deterministic execution-drop makes rejection
  replay-stable.
- **Capability scope:** gateway authentication ≠ authorization. The STF
  evaluates signer authority, capability grants (sponsor-scoped) and
  task state at execution; UI hints (projections) never authorize.
- **Policy version:** guides/policies are content-addressed
  (`GuideIngest` version + digest, `PolicyApprove` by policy ID);
  screening stamps the active guide version onto the task. UIs must
  display the pinned version/digest in previews (sponsor/worker/review
  desks do) and never silently re-sign different bytes.

## Review record

Protocol review checklist (maintainer sign-off on this issue):
replay protection (nonce + seen-set + unique journal ID) reviewed;
fork activation guest pinning reviewed; crash-window table above
matches `crash_point` instrumentation. Product review checklist:
each status string describes only its stated evidence (no `Verified`
without independent verification; proof-mode disclosure per #186);
previews show origin/account/chain/decoded action before signing.

Evidence: `scripts/test-connected-runtime.py` (crash/failover drill),
`scripts/test-projections.py` (authority/tamper drill),
`scripts/test-observability.py` (correlation + secret-exclusion),
`scripts/test-checkpoint-restore.py` (restore drill).
