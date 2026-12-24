# Extension DoD evidence index (#148)

Status note (2026-12-24): this file records code/CI evidence and the manual evidence still required. Do not tick #148 DoD boxes until CI + UI screenshots + ops CORS evidence are attached and explicit approval is given.

## CI runs (code/CI evidence)

Green CI on PR #253 (`feat/148-dod-gaps`, head `43632f0`, verified 2026-12-22):

- `Browser extension (MV3)` (unit/build/smoke) and `Extension localnet E2E (#176)`:
  https://github.com/Flow-Research/workstream-v2/actions/runs/50881704935
- CodeQL:
  https://github.com/Flow-Research/workstream-v2/actions/runs/50881704906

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

## Code-wise DoD status (evidence pending = screenshots/ops)

| DoD | Code/CI status | Manual evidence still needed (owner: you) |
|---|---|---|
| 1. Versioned MV3 package + install/update/permissions/recovery instructions; fresh-profile test | **Code/docs done** (`extension/src/manifest.json` v0.1.0 pinned key, `docs/extension/pilot-install.md`, build/smoke CI). | Fresh Edge profile screenshots: `edge://extensions` (name/version/MV3/permissions), popup loaded, reload/update, recovery steps. |
| 2. Account create, encrypted backup/restore compatible with Rust wallet, unlock, manual lock, idle auto-lock; same account on 2nd profile; no secrets exposed | **Code/CI done** (vault + age/Rust-compatible backup + lock/alarm + visible Export/Import UI in welcome/recovery/home; smoke + localnet E2E restore). | Profile A create/export/address screenshot; Profile B import/unlock same-address screenshot; note no secret in page DOM/console/network/`chrome.storage.sync`/logs. |
| 3. Provider API (connect/disconnect/account/network/typed tx), origin grants/revocation, no silent account access | **Code/CI done** (provider/grants + unit tests + E2E connect/revoke). | Screenshot/video/trace: unapproved origin blocked, connect grant, typed request, revoke/disconnect blocks again. |
| 4. Approval UI shows origin/chain/account/decoded action; reject unsupported/chain mismatch; explicit approval; reject/close/retry deterministic, no duplicate | **Code/CI done** (approval UI + localnet E2E approve/decline/revoke). | Approval-window screenshot showing Website/Network/Your wallet/Requested action/Request ID; capture approve + reject + close/retry (no duplicate). |
| 5. Track submitted action by tx id across restarts; pending/rejected/verified + explorer links | **Done/ticked** (#148 DoD 5). | None (already evidenced/ticked). |
| 6. CI real browser E2E against localnet + Rust signing vectors + trust boundary; CORS deployment confirmation | **Code/CI/docs done** (green CI runs, signing-vector tests, `docs/extension/adr-001-trust-boundary.md`). **Ops blocker remains.** | Attach green run links in PR/issue when ticking; ops must confirm deployed API CORS exact origin (`WORKSTREAM_API_ORIGINS=chrome-extension://kceihmiobchfkkjmcmehbbociojgadap`, no wildcard/credentials) with header proof. |

## Evidence capture checklist (DoD 1, 2, 3, 4, 6)

Stage screenshots locally outside the repo at
`C:\Users\HomePC\Desktop\workstream-148-evidence\` (suggested names:
`dod1-extensions.png`, `dod1-popup.png`,
`dod2-profileA-create-export.png`,
`dod2-profileB-import-same-address.png`, `dod3-grants-revoke.png`,
`dod4-approval-fields.png`, `dod4-approve-reject.png`,
`dod6-cors-ops-proof.png/txt`). Reference or attach them here / on PR #253
only after review and approval; do not commit binary screenshots by accident.

Follow `docs/extension/pilot-install.md` in a **fresh Microsoft Edge profile** with
the pinned unpacked build (`extension/dist`, id
`kceihmiobchfkkjmcmehbbociojgadap`, version in popup):

1. **DoD 1 — install/update/permissions/recovery:** `edge://extensions`
   screenshots (name/version/MV3, permissions `storage`, `alarms`, `windows`,
   `<all_urls>`), popup loaded, reload/update note and recovery steps from
   `pilot-install.md`.
2. **DoD 2 — encrypted backup/restore:** in profile A enter an 8+ character
   passphrase, **Create wallet**, **Lock wallet**, **Unlock wallet**, then
   **Export backup** (`workstream-wallet-backup.json`) and record the wallet
   address. In a second fresh profile **Import backup**, unlock with the same
   passphrase, and confirm the identical wallet address. Check that no
   passphrase/seed/age identity appears in page DOM, console, logs, network or
   `chrome.storage.sync`. CI smoke test covers the same popup flow.
3. **DoD 3 — provider API and grants:** on an unapproved origin, `getAccounts`
   returns `[]` and `request` fails with `UNAPPROVED_ORIGIN`; connect opens
   the approval window and grants only after **Approve**; typed request works;
   **revoke** / disconnect removes access. See `docs/extension/adr-001-trust-boundary.md`
   and `extension/tests/unit/{inpage,grants}.test.js`.
4. **DoD 4 — approval UI:** capture the extension-owned approval window showing
   **Website**, **Network**, **Your wallet**, **Requested action**, **Request ID**,
   plus **Approve**, **Reject** and closing the window (rejects the pending
   request). `Extension localnet E2E (#176)` covers approve/decline/revoke.
5. **DoD 6 — CI + ops:** attach the green run URLs above, signing vectors and
   trust boundary ADR; deployed CORS proof is still required from ops
   (`WORKSTREAM_API_ORIGINS=chrome-extension://kceihmiobchfkkjmcmehbbociojgadap`
   exact header on `/v1/session`, `/v1/submit`, `/v1/receipt/{request_id}`, no
   `Access-Control-Allow-Credentials: true`, no SW CORS errors). See
   `docs/extension/pilot-cors.md`.

Do not tick any #148 DoD box until CI, UI and deployed ops CORS evidence are
attached and approval to tick is given.
