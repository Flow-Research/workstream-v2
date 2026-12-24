import { expect, test } from "@playwright/test";
import { chromium } from "@playwright/test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("loads the unpacked extension in a fresh profile and renders the popup", async () => {
  const profile = await mkdtemp(join(tmpdir(), "workstream-extension-"));
  const extensionPath = resolve("dist");
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    args: [
      `--disable-extensions-except=${extensionPath}`,
      `--load-extension=${extensionPath}`,
    ],
  });

  try {
    const worker =
      context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
    const extensionId = new URL(worker.url()).host;
    expect(extensionId).toMatch(/^[a-p]{32}$/);

    const page = await context.newPage();
    await page.goto(`chrome-extension://${extensionId}/popup.html`);
    await expect(page.locator("#welcome-title")).toHaveText("Welcome to your wallet");
    await expect(page.getByRole("button", { name: "Continue without a wallet" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Import backup file" })).toBeVisible();
    await page.getByRole("button", { name: "Continue without a wallet" }).click();
    await expect(page.locator("#app-title")).toHaveText("your wallet");
    await expect(page.locator("#version")).toHaveText(/^\d+\.\d+\.\d+$/);

    // DoD 2 UI: back to welcome -> create -> recovery/export -> lock/unlock.
    await page.evaluate(() => localStorage.removeItem("ws_setup_skipped"));
    await page.reload();
    const passphrase = "smoke-passphrase-148";
    await page.locator("#vault-passphrase").fill(passphrase);
    await page.getByRole("button", { name: "Create new wallet" }).click();
    await expect(page.locator("#recovery-title")).toHaveText("Save or move your wallet");
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.locator("#vault-export").click(),
    ]);
    const backupPath = await download.path();
    expect(backupPath).toBeTruthy();
    await expect(page.locator("#backup-status-recovery")).toContainText("Backup saved");
    await page.getByRole("button", { name: "Continue to wallet" }).click();
    await expect(page.locator("#vault-state")).toHaveText("Unlocked");
    const account = await page.locator("#vault-account").textContent();
    expect(account).toMatch(/^Wallet address: 0x[a-f0-9]{64}$/);
    await expect(page.getByRole("button", { name: "Export backup" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Import backup" })).toBeVisible();

    await page.getByRole("button", { name: "Lock wallet", exact: true }).click();
    await expect(page.locator("#vault-state")).toHaveText("Locked");
    await page.locator("#vault-passphrase-home").fill(passphrase);
    await page.getByRole("button", { name: "Unlock wallet", exact: true }).click();
    await expect(page.locator("#vault-state")).toHaveText("Unlocked");
    expect(await page.locator("body").innerText()).not.toContain(passphrase);
    expect(await page.evaluate(() => chrome.storage.sync.get(null))).toEqual({});

    // Import the exported backup in a second fresh profile and unlock.
    const restoreProfile = await mkdtemp(join(tmpdir(), "workstream-restore-"));
    let restoreContext;
    try {
      restoreContext = await chromium.launchPersistentContext(restoreProfile, {
        channel: "chromium",
        headless: true,
        args: [
          `--disable-extensions-except=${extensionPath}`,
          `--load-extension=${extensionPath}`,
        ],
      });
      const restoreWorker =
        restoreContext.serviceWorkers()[0] ??
        (await restoreContext.waitForEvent("serviceworker"));
      const restorePage = await restoreContext.newPage();
      await restorePage.goto(`chrome-extension://${new URL(restoreWorker.url()).host}/popup.html`);
      await restorePage.locator("#vault-import-file").setInputFiles(backupPath);
      await expect(restorePage.locator("#backup-status")).toContainText("Backup imported");
      await restorePage.locator("#vault-passphrase").fill(passphrase);
      await restorePage.getByRole("button", { name: "Unlock existing wallet" }).click();
      await expect(restorePage.locator("#vault-state")).toHaveText("Unlocked");
      await expect(restorePage.locator("#vault-account")).toHaveText(account);
    } finally {
      await restoreContext?.close().catch(() => {});
      await rm(restoreProfile, { recursive: true, force: true });
    }

    // A missing approval renders a safe, disabled state.
    await page.goto(`chrome-extension://${extensionId}/approval.html?id=missing`);
    await expect(page.getByRole("heading", { name: "Approve WorkStream action" })).toBeVisible();
    await expect(page.locator("#status")).toHaveText("Request not found");
    await expect(page.locator("#approve")).toBeDisabled();

    // Even another extension page cannot clickjack the approval controls.
    await page.goto(`chrome-extension://${extensionId}/popup.html`);
    await page.evaluate(() => {
      const iframe = document.createElement("iframe");
      iframe.id = "approval-frame";
      iframe.src = "approval.html?id=missing";
      document.body.appendChild(iframe);
    });
    const frame = page.frameLocator("#approval-frame");
    await expect(frame.locator("#status")).toHaveText("Approval UI cannot be framed");
    await expect(frame.locator("#approve")).toBeDisabled();
  } finally {
    await context.close();
    await rm(profile, { recursive: true, force: true });
  }
});
