import { createBootstrap } from "./bootstrap.js";
import { createApiClient } from "./api-client.js";
import { createGrantsFeature } from "./grants.js";
import { createMockSigner } from "./mock-signer.js";
import { createTrackerFeature, DEFAULT_API_BASE } from "./tracker.js";
import { createVaultFeature } from "./vault.js";
import { encodeString, fromHex } from "./postcard.js";

// Add background features here. Feature modules call registerFeature with
// their own handlers; the service-worker entry point stays unchanged.
export const bootstrap = createBootstrap(chrome);

const tracker = createTrackerFeature({
  storage: chrome.storage.local,
  alarms: chrome.alarms,
  createClient: (options) => createApiClient(options),
  baseUrl: DEFAULT_API_BASE,
});

const vaultFeature = createVaultFeature({
  storage: chrome.storage.local,
  alarms: chrome.alarms,
});

// Signer adapter: once a vault exists it is the only signer (refuses when
// locked); before any vault is created the pilot mock keeps flows working.
const mockSigner = createMockSigner();
async function vaultSigner(request) {
  if (!(await vaultFeature.vault.hasVault())) return mockSigner(request);
  if (!(await vaultFeature.vault.isUnlocked())) {
    const error = new Error("vault locked; unlock to sign");
    error.code = "VAULT_LOCKED";
    throw error;
  }
  // Grants passes the provider request ({method, params, account});
  // build the unsigned transaction the vault signs (Rust-compatible).
  const METHOD_TO_ACTION = {
    workstream_createWorkItem: "ProjectCreate",
    workstream_submitWork: "SubmissionCreate",
  };
  const actionType = METHOD_TO_ACTION[request.method] ?? request.method;
  const payload =
    request.params?.payload ??
    (actionType === "ProjectCreate"
      ? Array.from(encodeString(request.params?.title ?? ""))
      : Array.from(new TextEncoder().encode(JSON.stringify(request.params ?? {}))));
  const signed = await vaultFeature.vault.signTransaction({
    chain_id: 1,
    account: Array.isArray(request.account)
      ? request.account
      : Array.from(fromHex(request.account)),
    nonce: { key_id: 0, seq: request.params?.seq ?? 0 },
    actions: [{ action_type: actionType, payload }],
    fee: request.params?.fee ?? { payer: "Self_", asset_id: 0, max_fee: 1_000 },
    auth: [],
    signature: null,
    public_key: null,
  });
  return {
    signature: signed.signature,
    public_key: signed.public_key,
    account: request.account,
    txBytes: Array.from(new TextEncoder().encode(JSON.stringify(signed))),
    txHash: `0x${request.id}`,
  };
}

bootstrap.registerFeature(vaultFeature);
bootstrap.registerFeature(tracker);
bootstrap.registerFeature(
  createGrantsFeature({
    storage: chrome.storage.local,
    windows: chrome.windows,
    runtime: chrome.runtime,
    signer: vaultSigner,
    accountProvider: async () =>
      (await vaultFeature.vault.hasVault()) && (await vaultFeature.vault.isUnlocked())
        ? vaultFeature.vault.account()
        : "mock-account-1",
    onSigned: (request, result) => tracker.record({ request, result }),
  }),
);
