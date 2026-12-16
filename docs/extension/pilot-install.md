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
4. Open the popup and confirm the heading `WorkStream Wallet` and version
   shown in the popup/approval UI.

## Update

1. Pull/build the new revision, then `npm run build` from `extension/`.
2. In `chrome://extensions`, choose **Reload** on the WorkStream Wallet card.
   Any open approval windows from the old service worker are stale; reopen or
   retry the originating request.
3. Re-check the extension id stays
   `kceihmiobchfkkjmcmehbbociojgadap` and the popup version increased as
   expected.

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

1. Use **Create** in the popup with an 8+ character passphrase. The 32-byte
   Ed25519 seed is encrypted at rest with PBKDF2-SHA256/AES-GCM in
   `chrome.storage.local`; only the service worker holds the derived key while
   unlocked.
2. **Lock** drops the derived key immediately; the 15-minute idle alarm also
   drops it. After a worker restart, unlock again with the passphrase.
3. **Export** produces the portable encrypted backup blob (pilot envelope).
   Store it outside the browser. It contains no plaintext seed.
4. On a second profile, build/load the same pinned extension, then **Import**
   the backup blob and unlock with the same passphrase. The account must match
   the original; signing uses the Rust-compatible Ed25519 seed and
   `sha256("WS:v1:tx:" || postcard(unsigned))` digest.
5. If restoring from a Rust CLI `backup.age`, use the Rust recovery identity
   path (`workstream-sign --backup backup.age`) or convert the seed into the
   browser vault with a new passphrase; do not paste plaintext seeds into a
   page or log. Cross-language vectors are in
   `crates/workstream-wallet/testdata/signing-vector.json`.

## Verification

- `npm run test:unit` in `extension/` (vault/Rust vector, grants, tracker).
- `npm test` in `extension/` (Vite build + fresh-profile smoke test).
- Localnet E2E: `WORKSTREAM_E2E_LOCALNET=1 npx playwright test tests/e2e/localnet-flow.spec.js`.
- CI: `Browser extension (MV3)` and `Extension localnet E2E (#176)` jobs.
