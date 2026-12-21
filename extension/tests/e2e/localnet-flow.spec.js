// #176: real unpacked extension against the connected localnet.
//
// Boots `make localnet-native`'s Python runner (ephemeral Postgres +
// prover/sequencer/node + browser API on :8443), then drives the full
// wallet journey in a fresh Chromium profile:
//   create vault -> unlock -> connect (approve) -> provider request ->
//   approval window -> signed submit -> verified receipt in the popup,
//   plus decline and revoke flows. No developer RPC edits or manual steps.
//
// Skipped automatically when WORKSTREAM_E2E_LOCALNET is unset (CI runs it
// in the dedicated localnet job; local runs opt in).
import { expect, test } from "@playwright/test";
import { chromium } from "@playwright/test";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const RUN = process.env.WORKSTREAM_E2E_LOCALNET === "1";
const API_BASE = process.env.WORKSTREAM_E2E_API_BASE ?? "https://localhost:8443";
const ROOT = resolve("..");
const PASSPHRASE = "e2e-passphrase-176";
// Manifest-pinned extension ID; the API CORS allowlist must contain this exact origin.
const EXTENSION_ID = "kceihmiobchfkkjmcmehbbociojgadap";

async function waitForExplorer(timeoutMs = 180_000) {
  const { execFileSync } = await import("node:child_process");
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      // curl -k: the dev CA is untrusted by Node's fetch; liveness only.
      execFileSync("curl", ["-sk", "-m", "3", `${API_BASE}/explorer`], {
        stdio: "ignore",
      });
      return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`localnet explorer never came up at ${API_BASE}`);
}

test.describe.configure({ mode: "serial" });

test("connect, approve, sign, verify, decline and revoke against localnet", async () => {
  test.skip(!RUN, "set WORKSTREAM_E2E_LOCALNET=1 to run against a live localnet-native stack");
  test.setTimeout(300_000);

  // Boot the native stack (no Docker). The seed fixture registers the test
  // vault account (seed 11 decimal / 0x0b) as a sponsor at nonce 0.
  const apiPort = new URL(API_BASE).port || "8443";
  const stack = spawn(
    "python3",
    ["scripts/localnet-native.py", "--api-port", apiPort],
    {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        WORKSTREAM_API_ORIGINS: `chrome-extension://${EXTENSION_ID}`,
      },
    },
  );
  let stackLog = "";
  stack.stdout.on("data", (d) => { stackLog += d; });
  stack.stderr.on("data", (d) => { stackLog += d; });

  const profile = await mkdtemp(join(tmpdir(), "workstream-e2e-"));
  const extensionPath = resolve("dist");
  let context;
  try {
    await waitForExplorer();
    // Wait until the seeded registration is verified before the wallet submits
    // its own action; otherwise the wallet's tx can overtake nonce 0.
    const seedDeadline = Date.now() + 180_000;
    while (!stackLog.includes("Seeded tx:") && Date.now() < seedDeadline) {
      await new Promise((r) => setTimeout(r, 250));
    }
    if (!stackLog.includes("Seeded tx:")) {
      throw new Error("sponsor registration fixture was not seeded");
    }
    context = await chromium.launchPersistentContext(profile, {
      channel: "chromium",
      headless: true,
      args: [
        `--disable-extensions-except=${extensionPath}`,
        `--load-extension=${extensionPath}`,
        "--ignore-certificate-errors", // dev CA is untrusted by design here
      ],
    });
    const worker =
      context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
    const extensionId = new URL(worker.url()).host;
    const ext = (path) => `chrome-extension://${extensionId}/${path}`;

    const popup = await context.newPage();
    await popup.goto(ext("popup.html"));
    await expect(popup.getByRole("heading", { name: "WorkStream Wallet" })).toBeVisible();

    // --- Vault: create (seed 11 decimal, matching connected_fixture) + unlock ---
    // Drive the worker directly (popup drives the same messages): create with
    // the same seed the seed fixture uses so the account is already a sponsor.
    const vaultResult = await popup.evaluate(async (passphrase) => {
      const created = await chrome.runtime.sendMessage({
        type: "vaultCreate",
        passphrase,
        seed: Array(32).fill(11),
      });
      return created;
    }, PASSPHRASE);
    expect(vaultResult.ok).toBeTruthy();
    // The worker may have suspended (dropping the in-memory key, as
    // designed); unlock explicitly, then reload so the popup reflects it.
    const unlocked = await popup.evaluate(async (passphrase) => {
      return chrome.runtime.sendMessage({ type: "vaultUnlock", passphrase });
    }, PASSPHRASE);
    expect(unlocked.ok).toBeTruthy();
    await popup.reload();
    await expect(popup.locator("#vault-state")).toHaveText(/Unlocked/);

    // --- Restore flow: export the encrypted blob, import into a fresh
    // profile, unlock, and assert the account is unchanged. No plaintext
    // seed crosses the extension boundary. ---
    const backup = await popup.evaluate(async () =>
      chrome.runtime.sendMessage({ type: "vaultExport" }),
    );
    expect(backup.ok).toBeTruthy();
    expect(backup.backup).toBeTruthy();
    expect(JSON.stringify(backup.backup)).not.toContain("11".repeat(32));
    const restoreProfile = await mkdtemp(join(tmpdir(), "workstream-restore-"));
    let restoreContext;
    try {
      restoreContext = await chromium.launchPersistentContext(restoreProfile, {
        channel: "chromium",
        headless: true,
        args: [
          `--disable-extensions-except=${extensionPath}`,
          `--load-extension=${extensionPath}`,
          "--ignore-certificate-errors",
        ],
      });
      const restoreWorker =
        restoreContext.serviceWorkers()[0] ??
        (await restoreContext.waitForEvent("serviceworker"));
      const restoreExt = (path) =>
        `chrome-extension://${new URL(restoreWorker.url()).host}/${path}`;
      const restorePopup = await restoreContext.newPage();
      await restorePopup.goto(restoreExt("popup.html"));
      const imported = await restorePopup.evaluate(async (blob) =>
        chrome.runtime.sendMessage({ type: "vaultImport", backup: blob }), backup.backup,
      );
      expect(imported.ok).toBeTruthy();
      await restorePopup.evaluate(async (passphrase) =>
        chrome.runtime.sendMessage({ type: "vaultUnlock", passphrase }), PASSPHRASE);
      await restorePopup.reload();
      await expect(restorePopup.locator("#vault-account")).toHaveText(
        await popup.locator("#vault-account").textContent(),
      );
    } finally {
      await restoreContext?.close().catch(() => {});
      await rm(restoreProfile, { recursive: true, force: true });
    }

    // --- Provider page: connect -> approval popup -> approve ---
    const dapp = await context.newPage();
    await dapp.goto("about:blank");
    await dapp.setContent(`<html><body><h1>dapp</h1></body></html>`);
    // The content script only runs on http(s) pages; use the explorer origin.
    await dapp.goto(`${API_BASE}/explorer`);
    await dapp.waitForFunction(() => window.workstream !== undefined, null, { timeout: 15_000 });

    const findApprovalPage = async (timeoutMs = 15_000) => {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        const found = context.pages().find((p) => p.url().includes("approval.html"));
        if (found) return found;
        await new Promise((r) => setTimeout(r, 250));
      }
      throw new Error("approval window never opened");
    };
    const connectPromise = dapp.evaluate(() => window.workstream.connect());
    const approval = await findApprovalPage();
    await expect(approval.locator("#approve")).toBeEnabled();
    await approval.getByRole("button", { name: "Approve" }).click();
    const connectResult = await connectPromise.catch(() => null);
    void connectResult; // connect resolves via getDecision polling in apps

    // --- Typed request: createWorkItem via the provider ---
    // request() resolves immediately with {status:"pending", requestId};
    // the decision arrives by polling getDecision (provider contract).
    const pollDecision = async (requestId) =>
      dapp.evaluate(async (id) => {
        for (let i = 0; i < 40; i += 1) {
          const d = await window.workstream.getDecision(id);
          if (d.status !== "pending") return d;
          await new Promise((r) => setTimeout(r, 250));
        }
        throw new Error("decision never resolved");
      }, requestId);

    const pendingRequest = await dapp.evaluate(async () =>
      window.workstream.request({
        method: "workstream_createWorkItem",
        params: { chainId: "workstream-local-1", title: "e2e-fixture", seq: 1 },
      }),
    );
    expect(pendingRequest.status).toBe("pending");
    const approval2 = await findApprovalPage();
    await approval2.getByRole("button", { name: "Approve" }).click();
    const decision = await pollDecision(pendingRequest.requestId);
    expect(decision.status).toBe("approved");
    expect(decision.result?.signature).toBeTruthy();

    // --- Decline flow: second request rejected deterministically ---
    const pendingDecline = await dapp.evaluate(async () =>
      window.workstream.request({
        method: "workstream_submitWork",
        params: { chainId: "workstream-local-1" },
      }),
    );
    const approval3 = await findApprovalPage();
    await approval3.getByRole("button", { name: "Reject" }).click();
    const declined = await pollDecision(pendingDecline.requestId);
    expect(declined.status).toBe("rejected");

    // --- Revoke: provider revoke removes the origin grant ---
    await dapp.evaluate(() => window.workstream.revoke(window.location.origin));
    const accounts = await dapp.evaluate(() => window.workstream.getAccounts());
    expect(accounts).toEqual([]);

    // --- Verified receipt: the tracker submits through the #130 API and
    // polls the receipt route. Wait until the API/localnet indexes it, then
    // assert the popup shows a VERIFIED state and an explorer receipt link.
    await popup.reload();
    await expect(popup.locator("#status")).not.toHaveText(/Loading/);
    let verified = false;
    let lastItems = [];
    for (let i = 0; i < 90 && !verified; i += 1) {
      const listed = await popup.evaluate(async () =>
        chrome.runtime.sendMessage({ type: "getTransactions" }),
      ).catch(() => null);
      const items = listed?.transactions ?? [];
      lastItems = items;
      for (const tx of items) {
        if (tx.status !== "verified" && (tx.id || tx.requestId || tx.txHash)) {
          await popup
            .evaluate(async (id) => chrome.runtime.sendMessage({ type: "refreshTransaction", id }), tx.id ?? tx.requestId ?? tx.txHash)
            .catch(() => {});
        }
      }
      await popup.getByRole("button", { name: /refresh/i }).click().catch(() => {});
      await popup.waitForTimeout(1000);
      verified = await popup.locator(".badge-verified").count().then((n) => n > 0);
    }
    expect(verified, `approved action did not reach VERIFIED state; txs=${JSON.stringify(lastItems.map((t) => ({id:t.id,status:t.status,apiError:t.apiError,txHash:t.txHash})))}`).toBeTruthy();
    await expect(popup.locator("a.tx-link")).toHaveCount(1);
  } catch (error) {
    console.error("localnet stack log (tail):\n", stackLog.slice(-4000));
    throw error;
  } finally {
    await context?.close().catch(() => {});
    await rm(profile, { recursive: true, force: true });
    stack.kill("SIGINT");
    await new Promise((r) => setTimeout(r, 3000));
    stack.kill("SIGKILL");
  }
});
