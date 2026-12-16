# Extension DoD evidence index (#148)

Green CI on `origin/main` (`5368efe`, 2026-12-10):

- Browser extension (MV3) unit/build/smoke:
  https://github.com/Flow-Research/workstream-v2/actions/runs/48519438403/job/149068209676
- Extension localnet E2E (#176):
  https://github.com/Flow-Research/workstream-v2/actions/runs/48519438403/job/149068271859

Merged implementation PRs:

- #192 scaffold/provider/tracker (`Closes #175`)
- #193 HTML + TypeScript + Tailwind UI revamp
- #234 encrypted vault and Rust-compatible signing (`Closes #174`)
- #235 localnet E2E flows (`Closes #176`)

Cross-language vector: `crates/workstream-wallet/testdata/signing-vector.json`
(from #224/#131). Extension verification: `extension/tests/unit/vault.test.js`.
