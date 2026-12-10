import { createBootstrap } from "./bootstrap.js";
import { createApiClient } from "./api-client.js";
import { createGrantsFeature } from "./grants.js";
import { createMockSigner } from "./mock-signer.js";
import { createTrackerFeature, DEFAULT_API_BASE } from "./tracker.js";
import { createVaultFeature } from "./vault.js";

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
  const signed = await vaultFeature.vault.signTransaction(request.tx);
  return {
    signature: signed.signature.map((b) => b.toString(16).padStart(2, "0")).join(""),
    account: request.account,
    txBytes: signed.txBytes ?? Array.from(new TextEncoder().encode(JSON.stringify(signed))),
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
    onSigned: (request, result) => tracker.record({ request, result }),
  }),
);
