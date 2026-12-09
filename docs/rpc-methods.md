# JSON-RPC method matrix

Both node listeners speak newline-delimited JSON-RPC 2.0 over TCP. Call
`rpc_methods` (alias `workstream.rpc_methods`) on either listener to
discover exactly what that listener serves at runtime:

```json
{"jsonrpc":"2.0","id":1,"method":"rpc_methods"}
```

The response is `{"listener":"development"|"connected","methods":[...]}`.

Auth model: the **development/standalone listener** is unauthenticated
loopback only — it serves just the allowlisted read/submit methods below
and denies everything else before dispatch. The **connected listener**
sits behind the node's mTLS/IPC identity; privileged operations
(build/prove/post/publish) are never exposed on either listener —
production happens only inside the writer/prover services over their
authenticated sockets. The browser-safe HTTPS API (`docs/browser-api.md`)
is the public read surface.

## Development / standalone listener

| Method | Params | Auth |
|---|---|---|
| `rpc_methods`, `workstream.rpc_methods` | — | none (loopback) |
| `workstream.sequencer.submitTransaction` | `SubmitTxRequest` | none (loopback) |
| `workstream.sequencer.previewBlock` | `BuildBlockRequest` | none (loopback); non-mutating draft |
| `workstream.sequencer.getMempoolStatus` | — | none (loopback) |
| `workstream.prover.getStatus` | — | none (loopback) |
| `workstream.prover.getSupportedGuests` | — | none (loopback) |
| `workstream.indexer.getEvents` | `IndexGetEventsRequest{block_number}` | none (loopback) |
| `workstream.indexer.getEventsByType` | `IndexGetEventsByTypeRequest{event_type}` | none (loopback) |
| `workstream.indexer.getStateRootAt` | `IndexGetStateRootAtRequest{block_number}` | none (loopback) |

Dispatch also knows the privileged methods (`buildBlock`, `proveBlock`,
`postBlock`, `postTx`, `publishBlock`, `verifyBlock`, …) for authenticated
transports, but the development listener denies them before dispatch.

## Connected listener (node gateway)

| Method | Params | Auth |
|---|---|---|
| `rpc_methods`, `workstream.rpc_methods` | — | node identity |
| `workstream.sequencer.submitTransaction` | `SubmitTxRequest` | node identity → writer IPC |
| `workstream.sequencer.previewBlock` | `BuildBlockRequest` | node identity → writer IPC (non-mutating) |
| `workstream.sequencer.getMempoolStatus` | — | node identity → writer IPC |
| `workstream.node.verifiedTip` | — | node identity |
| `workstream.node.getReceipt` | `{tx_hash}` | node identity |
| `workstream.indexer.getStatus` | — | node identity (projection) |
| `workstream.indexer.getPage` | `{kind,cursor,event_type,limit}` | node identity (projection) |
| `workstream.indexer.getEvents` | `{cursor,limit}` | node identity (projection events page) |
| `workstream.indexer.getEventsByType` | `{event_type,cursor,limit}` | node identity (filtered events page) |
| `workstream.indexer.getStateRootAt` | `{block_number}` | node identity (verified archive header) |

### Parity notes

- The read-only indexer queries exist on both listeners. Parameter shapes
  differ by backend: the standalone indexer is in-memory and keyed by
  `block_number`/`event_type`, while the connected gateway serves
  PostgreSQL projection pages (`cursor` is `height:tx_index:ordinal`,
  `limit` 1–200) — the same pagination as `GET /v1/events` on the browser
  API, which is the recommended public equivalent.
- `getStateRootAt` returns the header state root (`{version,smt_root,mmr_root}`
  or `null`) from the verified archive on the connected listener and from
  the in-memory index on the development listener.
- Unknown methods return `-32601` with a discovery hint on both listeners.
