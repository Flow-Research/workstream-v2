# Operator runbooks (#141)

The operator console (`/operator`, explorer shell) classifies chain
health read-only: verified/indexed heights, lag, freshness, proof
mode (expected vs actual guest profile is enforced at verifier startup
by the runtime profile — see `docs/proof-profiles.md`), and oldest
queued work. It takes no actions; privileged changes happen in the
writer/prover services with their own audit trails (journal, proof
job DB).

## Classify a stalled transaction (no private payloads)

| Signal | Metric / page | Meaning → action |
|---|---|---|
| Admission backlog | `workstream_admission_backlog` | Signed txs waiting for a block → writer health / publication stall runbook |
| Proof delay | `workstream_proof_delay_ms` | Oldest unfinished proof job → prover worker availability |
| DA failure | `workstream_da_failures_total` | Publication cannot reach archive → provider outage runbook (#126 drill) |
| Verification rejection | `workstream_verification_rejections_total` | Produced block failed verification → guest/fork mismatch (`docs/fork-rehearsal.md`) |
| Index lag | `workstream_index_lag_blocks` | Projection behind verified tip → indexer runbook (`docs/projections.md`) |
| Readiness blocked | `workstream_ready_blocked{reason}` + `/readyz` body | Exact failing dependency, 503 with reason string |

Correlate by `tx_hash`: writer/prover/node logs carry
trace/span/tx correlation IDs (never payloads, keys or witnesses —
asserted by `scripts/test-observability.py`).

## Page, escalate, recover

1. Alert fires (Prometheus rules in `config/prometheus-alerts.yml`,
   one per stall category) → open `/operator`; the classification line
   names the stall stage.
2. Escalate with the tx/block hash + metric snapshot; do not edit
   projection rows or journal state by hand (authority boundaries in
   `docs/trust-boundaries.md`).
3. Recovery is per-category above; after recovery confirm
   `/readyz` returns 200 and heights converge (lag → 0).
4. Record the incident (hash, stall category, duration, action) in
   the issue tracker; privileged service actions are already audit-
   logged by the journal/job DB.

## Reads vs authenticated actions

Console/explorer reads are unauthenticated local reads; all mutations
(submit, evidence upload) require session/workspace auth and signed
bytes. There is no operator mutation surface on the HTTP shell.
