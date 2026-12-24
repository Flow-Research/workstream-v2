# WorkStream Wallet pilot — install, update, permissions and recovery

Parent: #148. Scope: unpacked Manifest V3 Chromium pilot wallet.

## Install (fresh profile)

1. Build the extension from `extension/`:
   ```sh
   npm ci
   npm run build
   ```
   The loadable unpacked extension is `extension/dist/`.
2. Start Chromium/Chrome with a fresh profile, open `chrome://extensions`,
   enable **Developer mode**, choose **Load unpacked**, and select
   `extension/dist/`.
3. Confirm the extension id is
   `kceihmiobchfkkjmcmehbbociojgadap`. The id is pinned by the manifest key;
   a different id means a different build/key and invalidates the exact CORS
   origin below.
4. Click the extension icon (or open `chrome-extension://kceihmiobchfkkjmcmehbbociojgadap/popup.html`) and confirm the full-screen wallet opens with the heading `WorkStream Wallet` and the version shown.

## Update

1. Pull/build the new revision, then `npm run build` from `extension/`.
2. In `chrome://extensions`, choose **Reload** on the WorkStream Wallet card.
   Any open approval windows from the old service worker are stale; reopen or
   retry the originating request.
3. Re-check the extension id stays
   `kceihmiobchfkkjmcmehbbociojgadap` and the popup version increased as
   expected. Open the wallet and confirm the new UI loads.

## Permissions and trust boundary

- `storage`: local vault and transaction state. Secrets are only in
  `chrome.storage.local`; never `chrome.storage.sync`, page scripts, content
  scripts, logs or popup/approval DOM.
- `alarms`: idle auto-lock (15 minutes by default) and transaction refresh
  after service-worker restarts.
- `windows`: extension-owned approval popups.
- `<all_urls>` content script: required to inject the provider into the app
  page. Authority is still gated by per-origin grants and explicit approval.
- The API allowlist must include the exact extension origin
  `chrome-extension://kceihmiobchfkkjmcmehbbociojgadap`, with no wildcard and
  no `Allow-Credentials`. See `docs/extension/adr-001-trust-boundary.md`.

## Vault, backup and recovery

1. Open the wallet. On the welcome screen, enter a passphrase (8+ characters) and choose **Create new wallet**. (You can also choose **Import backup file** or **Continue without a wallet**.)
2. After creating a wallet, the recovery screen appears: **Save or move your wallet**. Choose **Export backup** to download `workstream-wallet-backup.json` (encrypted backup envelope; no plaintext seed). Then choose **Continue to wallet**.
3. The home screen shows your wallet status and wallet address when unlocked. **Lock wallet** drops the derived key immediately; the 15-minute idle alarm also drops it. After a worker restart, enter your passphrase and choose **Unlock wallet**.
4. On a second fresh profile, build/load the same pinned extension, choose **Import backup file** (or use the home-screen import), select `workstream-wallet-backup.json`, then enter the same passphrase and unlock. The wallet address must match the original; signing uses the Rust-compatible Ed25519 seed and `sha256("WS:v1:tx:" || postcard(unsigned))` digest.
5. If restoring from a Rust CLI `backup.age`, use the Rust recovery identity path (`workstream-sign --backup backup.age`) or convert the seed into the browser vault with a new passphrase; do not paste plaintext seeds into a page or log. Cross-language vectors are in `crates/workstream-wallet/testdata/signing-vector.json`.

Security notes: the 32-byte Ed25519 seed is encrypted at rest with PBKDF2-SHA256/AES-GCM in `chrome.storage.local`; only the service worker holds the derived key while unlocked. Never store secrets in page scripts, content scripts, logs, or `chrome.storage.sync`.

## Approving a website request

When a website asks to connect or submit an action, an extension-owned window
opens with a plain-language summary and five review fields: **Website**
(origin), **Network** (chain), **Your wallet** (account), **Requested action**
(decoded request), and **Request ID**. Choose **Approve** or **Reject**, or
close the window to cancel. Nothing is signed without approval, and the popup
lists approved actions as **Checking**, **Confirmed**, or **Declined** with a
**View confirmation** link when a receipt is available.

## Verification

- `npm run test:unit` in `extension/` (vault/Rust vector, grants, tracker).
- `npm test` in `extension/` (Vite build + fresh-profile smoke test).
- Localnet E2E: `WORKSTREAM_E2E_LOCALNET=1 npx playwright test tests/e2e/localnet-flow.spec.js`.
- CI: `Browser extension (MV3)` and `Extension localnet E2E (#176)` jobs.
