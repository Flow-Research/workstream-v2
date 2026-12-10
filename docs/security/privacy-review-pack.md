# Privacy review pack (#144) — for independent reviewer sign-off

Scope: shielded value transfers (`NoteTransfer`/`NoteWithdraw`,
`crates/workstream-stf/src/notes.rs`, `crates/workstream-core/src/privacy.rs`).
**Private-value use stays gated OFF until this review and a documented
launch decision (#146) pass.** This pack collects the claims a reviewer
must verify; it asserts nothing by itself.

## Inference matrix to verify

| Observer | Can infer (verify against code) |
|---|---|
| Sender | Own note plaintext, recipient nullifier commitment, amount |
| Recipient | Incoming note amount/asset via viewing key, nullifier on spend |
| Peers/validators | Ciphertext size/leaf counts, timing, public commitments only |
| Prover | Witness (note plaintext + opening) during proving — custody boundary |
| Operator | Metadata (hashes, heights, timing); never plaintext if keys stay client-side |

## Review checklist

- [ ] Viewing-key derivation: ownership separation between spend key
      and viewing key; who can derive what (code refs in pack appendix).
- [ ] Nullifier derivation: double-spend binding, linkability analysis.
- [ ] Witness handling: prover sees witnesses in-memory only; nothing
      persisted or logged (check job DB schema + log assertions).
- [ ] Disclosure claims: every user-facing privacy statement mapped to
      a code-enforced property or removed.
- [ ] Findings recorded with severity + remediation evidence; launch
      decision recorded on #144 (gate stays closed until then).

## Existing supporting evidence (not a substitute for review)

- STF note spend/double-spend tests (`crates/workstream-stf` suite).
- Log/secret-exclusion assertions (`scripts/test-observability.py`).
- Evidence-store digest binding (#133) — evidence bytes never enter
  chain payloads or receipts.
