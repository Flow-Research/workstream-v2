# Localnet — Local Development Environment

This guide explains how to run the WorkStream component stack (sequencer,
prover, node) locally. There are three distinct modes; they bind different
listeners, so check the table for the mode you picked before assuming a
port is open.

## Prerequisites

- **Rust** (via [rustup](https://rustup.rs)) for building/testing
- **PostgreSQL 16 binaries** (`initdb`, `pg_ctl`, `psql`) for the connected
  modes — macOS: `brew install postgresql@16`
- **Docker** — only for the containerized mode (Option 3)
- **make** for the Makefile targets

If you are starting fresh, run the setup script and it will verify everything:

```bash
./scripts/devsetup.sh
```

## Option 1: Connected stack natively, no Docker (recommended)

```bash
make localnet-native   # or: python3 scripts/localnet-native.py --help
```

This one command builds the binaries, generates throwaway dev identities,
starts an ephemeral socket-only PostgreSQL cluster (with `--locale=C` for
macOS, in a short `/tmp` directory so Unix socket paths stay within
limits), and runs prover + sequencer (writer) + node with the browser API
enabled. It seeds one signed fixture transaction and waits until it
verifies, then prints the explorer URL. Press Ctrl+C to stop everything;
the runtime directory is removed unless `--keep` is passed.

Listeners in this mode:

| Listener | Where | Purpose |
|---|---|---|
| PostgreSQL | Unix socket only (no TCP) | proof jobs + projections |
| `writer.sock`, `worker.sock` | Unix sockets in the runtime dir | sequencer writer / proof worker IPC (mTLS) |
| Node JSON-RPC | `127.0.0.1:<ephemeral port>` (printed at startup) | submission/status RPC |
| Browser API + explorer | `https://localhost:8443/explorer` | read/forward HTTPS API |

Trust the generated dev CA once (the script prints the exact command and
writes full instructions to `TRUST.md` in the runtime dir):

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <runtime-dir>/identities/ca.pem
```

## Option 2: Standalone binaries (no IPC, no shared chain)

Each binary reads a TOML config file with this precedence
(later wins): built-in defaults → TOML file → `WORKSTREAM_*` env vars → CLI flags.

```bash
make run-sequencer   # standalone block-production loop
make run-prover      # standalone prover heartbeat loop
make run-node        # standalone node verifier loop
```

In standalone mode the binaries bind **almost nothing** — advertised ports
in example configs are config values, not listeners:

| Binary | Binds by default | Notes |
|---|---|---|
| sequencer | nothing | `port` (8545) is logged only; the loop produces blocks in-process |
| prover | nothing | no prover HTTP listener exists |
| node | nothing | TCP RPC binds only when `rpc_port` is configured (see `config/node.example.toml`); `p2p_port` (30303) is logged only, no P2P listener is started |

Pass `--metrics-port PORT` to any binary to get the loopback
`/livez`/`/readyz`/`/metrics` endpoints (see Monitoring below) — that is
the only way standalone mode serves HTTP. For a connected multi-process
chain, use Option 1 instead.

The full JSON-RPC surface for both listeners (including the `rpc_methods`
discovery call) is documented in [`docs/rpc-methods.md`](../rpc-methods.md).

Override ports or log levels without editing the example configs:

```bash
WORKSTREAM_SEQUENCER_PORT=9000 make run-sequencer
WORKSTREAM_NODE_P2P_PORT=30304 make run-node
WORKSTREAM_PROVER_ZKVM=sp1 make run-prover
```

## Option 3: Run the localnet in Docker

```bash
make localnet-up      # build + start all services
make localnet-status  # show service state
make localnet-logs    # tail logs
make localnet-down    # stop + remove containers
```

The Compose file publishes **no host ports by default**. Inside the
compose network the node serves JSON-RPC on `8545` and the browser API on
`8443`, and each service exposes metrics on `9090`. To reach the explorer
from your host browser, publish the API port yourself, e.g.
`docker compose up -d` with an override mapping `8443:8443` on the node
service (the node already binds `0.0.0.0` with an exact-origin CORS
allowlist for `https://localhost:8443` in that setup). Identity, journal
and PostgreSQL state live in named volumes (`writer-data`, `jobs-data`,
`ipc`, …), removed by `make localnet-down`.

## Development loop

```bash
make help        # overview of all targets
make ci          # run exactly what CI runs
make test-doc    # documentation tests
make clippy-fix  # auto-fix lint suggestions
```

Useful scripts:

```bash
./scripts/check.sh             # CI parity checks
./scripts/devsetup.sh          # tool verification + build + test
./scripts/localnet-native.py   # connected stack without Docker
./scripts/localnet-up.sh       # dockerized localnet
./scripts/localnet-down.sh
./scripts/test-connected-runtime.py  # connected-mode drill (crash/failover)
```

## Notes

- All binaries use the shared `workstream-core` config system
  (`config/*.example.toml`). Copy examples to `config/*.toml` for
  project-specific overrides that stay untracked.
- The config system is documented in `docs/ARCHITECTURE.md` → *Configuration*.
- Logs respect `RUST_LOG`/`log_level` config; defaults are `info`.
- Connected mode (Options 1 and 3) requires `WORKSTREAM_RUNTIME_DIR` to
  point at a private absolute directory for the IPC sockets; service
  identities come from `WORKSTREAM_IDENTITY_DIR` per role. See
  `docs/connected-runtime.md`.

## Monitoring

Pass `--metrics-port PORT` to each binary (use distinct ports, e.g. 9101–9103).
The optional HTTP listener binds to `127.0.0.1`. Scrape `/metrics` under
Prometheus job `workstream` and load `config/prometheus-alerts.yml` via
`rule_files` to route component outages and RPC errors to Alertmanager.
Counters are per process and reset on restart. `/healthz` checks HTTP liveness;
/readyz` returns 503 with the blocking reasons in the body (for example
`not ready: publication_stalled`) until the first successful component
heartbeat, after 30 seconds without one, while publication is stalled, while
the oldest proof job exceeds 120s, or while index lag exceeds 2 blocks. The
same reasons are exported as `workstream_ready_blocked{reason="..."}`.
Readiness is dependency health, not chain finality. Run the scraper in the
same network namespace or use a tunnel.
