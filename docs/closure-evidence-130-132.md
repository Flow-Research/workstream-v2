# Closure evidence: browser API (#130) and explorer (#132)

This record maps each Definition-of-Done item of #130 and #132 to the
implementation and automated evidence now on `main`, per those issues'
requirement to link evidence before closure. It is a documentation-only
change; no behavior changes.

## #130 — Publish a browser-safe HTTPS API and generated TypeScript client

| DoD item | Implementation | Evidence |
|---|---|---|
| Versioned contract with stable errors, request IDs, network, read height | `Envelope{api_version, request_id, network, read_height, indexed_height, data\|error}` with stable `ErrorCode` strings (`crates/workstream-api/src/contract.rs`); OpenAPI 3.1 via `openapi::document()` | `server.rs` contract tests (envelope shape on success/error paths); `openapi` schema-equality test vs checked-in `client/openapi.json` |
| TypeScript and Rust agree on shared serialization and signing vectors | Checked-in `crates/workstream-api/testdata/vectors.json` consumed by both sides | Rust: `vectors::tests::{rust_matches_shared_ed25519_vectors, rust_matches_shared_domain_hash}`; TS: `client/test/vectors.test.ts` (`npm test` — "Rust/TypeScript vectors agree: ed25519 key, signature, domain hash") |
| Contract tests: expired sessions | Session middleware + injected expiry in tests | `server::tests::expired_session_is_rejected` |
| Contract tests: duplicate requests | Per-session `X-Request-Id` idempotency cache (`DUPLICATE_REQUEST` on body change) | `server::tests::idempotency_rejects_reused_request_id_with_different_body` |
| Contract tests: stale projections | Envelope `read_height`/`indexed_height` + `stale` flags | `server::tests::stale_projection_is_visible_in_envelope_and_data` |
| Keys client-side; protocol validation reused | Only already-signed bytes accepted; `SubmitTxRequest::validate` + `TxValidator` revalidation (`browser_api.rs`) | Extension review (#192) + server contract tests |

## #132 — Ship a read-only verified chain and work explorer

| DoD item | Implementation | Evidence |
|---|---|---|
| Display indexed and verified heights on reads | Explorer header (`Verified height` / `Indexed height` + freshness) from backend heights; API envelope carries both heights | `scripts/test-projections.py` (status/page/explorer assertions, stale-cursor manipulation) |
| Unknown, pending, stale, rejected, verified distinguishable without color | Text labels: `Unknown · No receipt recorded`, `Pending`, `Stale`/`Current`, `Rejected` (journal status), `Verified` + proof-mode note (#186) | `test-projections.py` explorer assertions; `server::tests::proof_mode_is_disclosed_on_chain_receipt_and_explorer` covering API + explorer for both modes |
| Receipt deep link works after reconnect and projection rebuild | Deep links are stateless (`/explorer?kind=receipt&key=…` re-resolves against verifier/projection each load) | `test-projections.py` wipe/rebuild section: `Wipe/rebuild: all five projection tables match the original snapshot` then explorer receipt assertions pass again post-rebuild; mid-batch crash/restart section covers reconnect |

## Verification commands

```bash
cargo test -p workstream-api            # contract + vector tests
cd crates/workstream-api/client && npm ci && npm run typecheck && npm test
python3 scripts/test-projections.py     # explorer + rebuild drill (exit 0)
```
