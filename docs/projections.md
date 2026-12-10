# Verified-block projections (#128)

Closure evidence: `python3 scripts/test-projections.py` (exit 0)
exercises every DoD item below — mid-batch crash rollback (`Mid-batch
crash: projection cursor and rows both rolled back`), restart replay
without duplication (`Mid-batch restart: verifier replayed block 1 and
indexed it once`), wipe/rebuild equality (`Wipe/rebuild: all five
projection tables match the original snapshot`), forged-row authority
(`Projection authority: forged grant visible in read model, chain
rejected the action`; `Authority rebuild: forged projection row
removed; authoritative tip unchanged`), and stale/current read
distinction via cursor manipulation. Implementation:
`src/bin/node/src/projection.rs` (`Projection::apply` commits rows +
cursor in one transaction with height-continuity checks).

PostgreSQL projections index verifier-accepted blocks after full proof, fork,
execution, and state-root verification. They are derived views only: the state
transition function, writer admission, receipt authority, and verifier never
read projection tables. Editing a projection cannot authorize a transaction.

## Model

- **Source of truth:** the immutable `verified_blocks` log stores the exact
  verified block bytes, accepted state root, and DA reference. It is populated
  only from `Node::apply_block` results in the connected verifier loop.
- **Atomic cursor:** `projection_meta.indexed_height` and all derived rows for
  a block are committed in one PostgreSQL transaction. A crash at
  `projection-mid-batch` (debug/dev only) aborts before commit, so a restart
  replays the same verified block without partial rows or cursor skew.
- **Authority boundary:** `workstream.node.getReceipt` continues to report
  `Verified` from the verifier's accepted transaction set and writer status
  from the writer journal. `projection_receipts` is a paginated read model of
  those verified outcomes, not an admission or authorization input.
- **Rebuild:** `workstream-reindex` wipes derived tables, resets the cursor,
  and replays `verified_blocks` through a fresh in-memory verifier before
  committing each block. The rebuilt state must match the original projection.

## Tables

`projection_events`, `projection_work_items`, `projection_grants`,
`projection_reviews`, and `projection_receipts` are derived from verified
events/transactions. `projection_status` exposes verified/indexed heights and
lag from committed metadata. Event order is preserved as
`(height, tx_index, ordinal)`; grant rows carry the transaction account as the
grantor because `actor.granted` / `actor.revoked` payloads do not include it.

## RPC

Connected nodes expose read-only projection methods when configured:

- `workstream.indexer.getStatus` → verified height, indexed height, lag,
  indexed state root/DA reference, schema version, timestamp.
- `workstream.indexer.getPage` → `{ kind, cursor?, event_type?, limit? }`
  returning stable `items` and `next_cursor`. Supported kinds: `events`,
  `work_items`, `grants`, `reviews`, `receipts`.

Pages are cursor-based and ordered by `(height, tx_index, ordinal)`. The
response cursor is independent of verified height so readers can observe lag.

## Operations

Set `WORKSTREAM_PROJECTIONS_SOCKET`, `WORKSTREAM_PROJECTIONS_PORT`,
`WORKSTREAM_PROJECTIONS_PASSWORD_FILE` (optional), and a PostgreSQL database
named `projections` owned by role `projection`. `scripts/init-projections.sh`
creates the role when bootstrapping a fresh PostgreSQL volume.

### Standalone indexer service (#147)

The indexer is packaged as its own Compose profile and entrypoint:

```bash
make localnet-up                                  # connected stack + jobdb
docker compose --profile indexer up -d indexer   # backfill + follow the tip
```

- Entry: `workstream-indexer` (the connected node; same binary as
  `workstream-node`, bound to projection reads only — it never connects to
  the writer and cannot authorize actions).
- Ports: JSON-RPC `8546`, browser API/explorer `8444` (host-published).
- Identity: dedicated `indexer` role from
  `scripts/dev-service-identities.sh` (`WORKSTREAM_DEV_TLS_ROLES` adds it);
  least-privilege `projection` PostgreSQL role, read-only socket volume.
- Empty-database quickstart: the profile above against a fresh `jobdb`
  volume backfills the verified archive into projections, then follows
  new blocks. Membership/continuity mismatches surface as errors without
  advancing the cursor (see `Projection::apply` height checks).
- Rebuild: `docker compose --profile indexer run --rm indexer workstream-reindex`
  wipes derived tables and replays `verified_blocks` (canonical chain
  state untouched). Kill/restart is safe: cursor+rows commit atomically
  per block, so a restart resumes at the last committed height.

Diagnosing stale reads: compare `workstream.indexer.getStatus`
(`indexed_height` vs `verified_height`, `lag`) and the
`workstream_index_lag_blocks` metric / `IndexLagStall` alert. If the
upstream verifier is unavailable the indexer reports lag rather than
advancing; rebuild with `workstream-reindex` once it recovers.

`python3 scripts/test-projections.py` exercises mid-batch restart, wipe/rebuild
comparison, pagination/status, and projection tampering that cannot change
authoritative receipt or admission behavior.

Residual gaps: hosted CI does not run the socket-only PostgreSQL projection
drill in this change; the drill is deterministic local evidence. The generic
standalone node RPC server does not yet expose projection reads; connected
mode (including the standalone indexer service above) is the supported
runtime path.