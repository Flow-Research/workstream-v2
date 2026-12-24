import "./styles.css";

type TxStatus = "pending" | "verified" | "rejected";
type Transaction = {
  id: string;
  txHash: string;
  status: TxStatus;
  label: string;
  method?: string | null;
  origin?: string | null;
  explorerUrl?: string;
  apiError?: { code: string; message?: string } | null;
};

type RuntimeResponse<T = Record<string, unknown>> = T & {
  ok?: boolean;
  error?: { code?: string; message?: string };
};

const statusEl = document.getElementById("status") as HTMLSpanElement;
const listEl = document.getElementById("transactions") as HTMLUListElement;
const versionEl = document.getElementById("version") as HTMLSpanElement;
const refreshBtn = document.getElementById("refresh") as HTMLButtonElement;

async function hideLoader(afterMs: number) {
  const loader = document.getElementById("loader");
  if (!loader) return;
  await new Promise((resolve) => setTimeout(resolve, afterMs));
  loader.classList.add("hidden");
  setTimeout(() => loader.remove(), 340);
}

function badgeClass(status: TxStatus): string {
  if (status === "verified") return "badge-verified";
  if (status === "rejected") return "badge-rejected";
  return "badge-pending";
}

function badgeText(tx: Transaction): string {
  if (tx.status === "verified") return "Confirmed";
  if (tx.status === "rejected") return "Declined";
  return "Checking";
}

function actionLabel(method?: string | null): string {
  if (method === "workstream_createWorkItem") return "Create work item";
  if (method === "workstream_submitWork") return "Submit work";
  return method ?? "Unknown action";
}

function friendlyError(message: string): string {
  if (message.includes("no vault to export")) return "Create or import a wallet before exporting.";
  if (message.includes("invalid backup blob")) return "That file is not a WorkStream backup.";
  if (message.includes("no vault; create one first")) return "Create or import a wallet first.";
  if (message.includes("vault locked")) return "Unlock your wallet first.";
  if (message.includes("decrypt")) return "That passphrase did not unlock this wallet.";
  return message;
}

function render(transactions: Transaction[]) {
  listEl.replaceChildren();
  if (transactions.length === 0) {
    statusEl.textContent = "No activity yet";
    const empty = document.createElement("li");
    empty.className = "empty-state";
    const strong = document.createElement("strong");
    strong.textContent = "Nothing here yet";
    const text = document.createElement("div");
    text.textContent = "When you approve an action on a website, it will show up here.";
    empty.append(strong, text);
    listEl.append(empty);
    return;
  }

  statusEl.textContent = `${transactions.length} ${transactions.length === 1 ? "action" : "actions"}`;
  for (const tx of transactions) {
    const item = document.createElement("li");
    item.className = "tx-card";

    const top = document.createElement("div");
    top.className = "tx-top";

    const title = document.createElement("div");
    title.className = "tx-hash";
    title.textContent = actionLabel(tx.method);

    const badge = document.createElement("span");
    badge.className = `badge ${badgeClass(tx.status)}`;
    badge.textContent = badgeText(tx);
    badge.setAttribute("aria-label", tx.label || badgeText(tx));

    top.append(title, badge);

    const meta = document.createElement("div");
    meta.className = "tx-meta";
    const parts = [`Website: ${tx.origin ?? "unknown"}`, `Reference: ${tx.txHash}`];
    if (tx.apiError?.code) parts.push(`Issue: ${tx.apiError.code}`);
    meta.textContent = parts.join(" - ");

    item.append(top, meta);

    if (tx.explorerUrl) {
      const link = document.createElement("a");
      link.className = "tx-link";
      link.href = tx.explorerUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "View confirmation";
      item.append(link);
    }

    listEl.append(item);
  }
}

async function send<T = Record<string, unknown>>(message: unknown): Promise<RuntimeResponse<T>> {
  const response = (await chrome.runtime.sendMessage(message)) as RuntimeResponse<T> | undefined;
  if (!response?.ok) throw new Error(response?.error?.message ?? "Request failed");
  return response;
}

async function load() {
  try {
    const response = await send<{ transactions: Transaction[] }>({ type: "getTransactions" });
    render(response.transactions ?? []);
  } catch (error) {
    statusEl.textContent = error instanceof Error ? error.message : "Request failed";
  }
}

versionEl.textContent = chrome.runtime.getManifest().version;

function buildMatrix() {
  const matrix = document.getElementById("matrix");
  if (!matrix) return;
  const chars = "WORKSTREAM ";
  const total = 64;
  for (let i = 0; i < total; i += 1) {
    const stream = document.createElement("div");
    stream.className = "matrix-stream horizontal";
    const len = 22 + (i % 10) * 4;
    for (let j = 0; j < len; j += 1) {
      const span = document.createElement("span");
      span.textContent = chars[(i + j) % chars.length];
      if (j % 7 === 0) span.className = "hot";
      stream.appendChild(span);
    }
    stream.style.top = `${(i * 37 % 105) - 2}%`;
    stream.style.left = "0";
    stream.style.animationDuration = `${7 + (i % 12) * 0.7}s`;
    stream.style.animationDelay = `${-((i * 13) % 60) * 0.2}s`;
    stream.style.opacity = `${0.45 + (i % 6) * 0.08}`;
    stream.style.fontSize = `${14 + (i % 2)}px`;
    matrix.appendChild(stream);
  }
}

buildMatrix();

refreshBtn.addEventListener("click", async () => {
  refreshBtn.disabled = true;
  statusEl.textContent = "Refreshing...";
  try {
    const response = await send<{ transactions: Transaction[] }>({ type: "getTransactions" });
    for (const tx of (response.transactions ?? []).filter((item) => item.status === "pending")) {
      await send({ type: "refreshTransaction", id: tx.id });
    }
    await load();
  } catch (error) {
    statusEl.textContent = error instanceof Error ? error.message : "Request failed";
  } finally {
    refreshBtn.disabled = false;
  }
});

// Vault controls (#174): create/unlock/lock only; the popup never sees
// key material; the service worker owns the decrypted seed.

const screenWelcome = document.getElementById("screen-welcome") as HTMLElement | null;
const screenRecovery = document.getElementById("screen-recovery") as HTMLElement | null;
const screenHome = document.getElementById("screen-home") as HTMLElement | null;

const vaultStateEl = document.getElementById("vault-state") as HTMLSpanElement | null;
const vaultAccountEl = document.getElementById("vault-account") as HTMLParagraphElement | null;
const copyAddressBtn = document.getElementById("copy-address") as HTMLButtonElement | null;
const lockBtn = document.getElementById("vault-lock") as HTMLButtonElement | null;
const skipSetupBtn = document.getElementById("skip-setup") as HTMLButtonElement | null;
const recoveryContinueBtn = document.getElementById("recovery-continue") as HTMLButtonElement | null;

// Welcome controls
const createBtn = document.getElementById("vault-create") as HTMLButtonElement | null;
const unlockBtn = document.getElementById("vault-unlock") as HTMLButtonElement | null;
const welcomePassEl = document.getElementById("vault-passphrase") as HTMLInputElement | null;
const welcomeMsgEl = document.getElementById("vault-message") as HTMLParagraphElement | null;
const importBtn = document.getElementById("vault-import") as HTMLButtonElement | null;
const importFileEl = document.getElementById("vault-import-file") as HTMLInputElement | null;
const welcomeBackupStatusEl = document.getElementById("backup-status") as HTMLParagraphElement | null;

// Recovery controls
const exportBtn = document.getElementById("vault-export") as HTMLButtonElement | null;
const recoveryBackupStatusEl = document.getElementById("backup-status-recovery") as HTMLParagraphElement | null;

// Home controls
const homePassEl = document.getElementById("vault-passphrase-home") as HTMLInputElement | null;
const createHomeBtn = document.getElementById("vault-create-home") as HTMLButtonElement | null;
const unlockHomeBtn = document.getElementById("vault-unlock-home") as HTMLButtonElement | null;
const homeMsgEl = document.getElementById("vault-message-home") as HTMLParagraphElement | null;
const exportHomeBtn = document.getElementById("vault-export-home") as HTMLButtonElement | null;
const importHomeBtn = document.getElementById("vault-import-home") as HTMLButtonElement | null;
const importHomeFileEl = document.getElementById("vault-import-file-home") as HTMLInputElement | null;
const homeBackupStatusEl = document.getElementById("backup-status-home") as HTMLParagraphElement | null;

const SKIP_KEY = "ws_setup_skipped";

let currentAddress = "";
let copyResetTimer: number | undefined;
let hasVault = false;
let isUnlocked = false;

type ScreenName = "welcome" | "recovery" | "home";

function showScreen(name: ScreenName) {
  screenWelcome?.toggleAttribute("hidden", name !== "welcome");
  screenRecovery?.toggleAttribute("hidden", name !== "recovery");
  screenHome?.toggleAttribute("hidden", name !== "home");
}

function setText(el: HTMLElement | null, message: string, isError = false) {
  if (!el) return;
  el.textContent = message;
  el.className = isError ? "error-banner" : "inline-status";
}

function setVaultControls() {
  if (createBtn) createBtn.disabled = hasVault;
  if (createHomeBtn) {
    createHomeBtn.style.display = hasVault ? "none" : "";
    (createHomeBtn as HTMLButtonElement).disabled = false;
  }
  if (unlockBtn) unlockBtn.disabled = !hasVault || isUnlocked;
  if (unlockHomeBtn) {
    unlockHomeBtn.style.display = hasVault ? "" : "none";
    unlockHomeBtn.disabled = !hasVault || isUnlocked;
  }
  if (lockBtn) lockBtn.disabled = !isUnlocked;
  if (exportBtn) exportBtn.disabled = !hasVault;
  if (exportHomeBtn) exportHomeBtn.disabled = !hasVault;
  if (copyAddressBtn) copyAddressBtn.disabled = !isUnlocked || !currentAddress;
}

function setCopiedState(copied: boolean) {
  if (!copyAddressBtn) return;
  copyAddressBtn.classList.toggle("copied", copied);
  const label = copyAddressBtn.querySelector(".copy-label");
  if (label) label.textContent = copied ? "Copied" : "Copy";
  copyAddressBtn.setAttribute("aria-label", copied ? "Wallet address copied" : "Copy wallet address");
}

async function refreshVaultStatus() {
  if (!vaultStateEl) return;
  try {
    const response = await send<{ hasVault: boolean; unlocked: boolean; account?: string | null }>({
      type: "vaultStatus",
    });
    hasVault = Boolean(response.hasVault);
    isUnlocked = Boolean(response.unlocked);
    vaultStateEl.textContent = isUnlocked ? "Unlocked" : hasVault ? "Locked" : "No wallet yet";
    currentAddress = response.account ?? "";
    setVaultControls();
    if (vaultAccountEl) {
      vaultAccountEl.textContent = currentAddress
        ? `Wallet address: ${currentAddress}`
        : "Create a wallet to see your address";
    }
    if (!currentAddress) setCopiedState(false);
  } catch {
    vaultStateEl.textContent = "Unavailable";
  }
}

function friendlyPassError(type: "vaultCreate" | "vaultUnlock") {
  return type === "vaultCreate"
    ? "Use a passphrase with at least 8 characters."
    : "Enter your passphrase to unlock.";
}

async function handleCreate(passEl: HTMLInputElement | null, msgEl: HTMLElement | null) {
  const passphrase = passEl?.value ?? "";
  if (passphrase.length < 8) {
    setText(msgEl, "Use a passphrase with at least 8 characters.", true);
    return;
  }
  try {
    await send({ type: "vaultCreate", passphrase });
    if (passEl) passEl.value = "";
    setText(msgEl, "Wallet created.");
    await refreshVaultStatus();
    showScreen("recovery");
  } catch (error) {
    setText(msgEl, friendlyError(error instanceof Error ? error.message : "Something went wrong"), true);
  }
}

async function handleUnlock(passEl: HTMLInputElement | null, msgEl: HTMLElement | null) {
  const passphrase = passEl?.value ?? "";
  if (passphrase.length < 8) {
    setText(msgEl, "Enter your passphrase to unlock.", true);
    return;
  }
  try {
    await send({ type: "vaultUnlock", passphrase });
    if (passEl) passEl.value = "";
    setText(msgEl, "Wallet unlocked.");
    await refreshVaultStatus();
    // If they unlocked from welcome (e.g. after import), go home.
    if (!screenHome?.hasAttribute("hidden")) {
      // already home
    } else {
      showScreen("home");
    }
  } catch (error) {
    setText(msgEl, friendlyError(error instanceof Error ? error.message : "Something went wrong"), true);
  }
}

async function handleLock(msgEl: HTMLElement | null) {
  try {
    await send({ type: "vaultLock" });
    setText(msgEl, "Wallet locked. Enter your passphrase to unlock.");
  } catch (error) {
    setText(msgEl, friendlyError(error instanceof Error ? error.message : "Something went wrong"), true);
  }
  await refreshVaultStatus();
}

async function handleExport(btn: HTMLButtonElement | null, statusEl: HTMLElement | null) {
  if (btn) btn.disabled = true;
  setText(statusEl, "Preparing your encrypted backup...");
  try {
    const response = await send<{ backup: unknown }>({ type: "vaultExport" });
    if (!response.backup) throw new Error("No backup returned");
    downloadJson("workstream-wallet-backup.json", response.backup);
    setText(statusEl, "Backup saved. Keep the file somewhere safe; it is encrypted with your passphrase.");
  } catch (error) {
    setText(statusEl, friendlyError(error instanceof Error ? error.message : "Export failed"), true);
  } finally {
    await refreshVaultStatus();
  }
}

async function handleImport(file: File | undefined, fileInput: HTMLInputElement | null, btn: HTMLButtonElement | null, statusEl: HTMLElement | null) {
  if (!file) return;
  if (btn) btn.disabled = true;
  setText(statusEl, "Restoring your wallet...");
  try {
    const text = await file.text();
    const backup = JSON.parse(text) as unknown;
    await send({ type: "vaultImport", backup });
    setText(statusEl, "Backup imported. Enter your passphrase and choose Unlock wallet.");
    await refreshVaultStatus();
  } catch (error) {
    setText(statusEl, friendlyError(error instanceof Error ? error.message : "Import failed"), true);
  } finally {
    if (fileInput) fileInput.value = "";
    if (btn) btn.disabled = false;
    await refreshVaultStatus();
  }
}

function downloadJson(filename: string, value: unknown) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

copyAddressBtn?.addEventListener("click", async () => {
  if (!currentAddress) return;
  try {
    await navigator.clipboard.writeText(currentAddress);
    setCopiedState(true);
    window.clearTimeout(copyResetTimer);
    copyResetTimer = window.setTimeout(() => setCopiedState(false), 1800);
  } catch {
    setText(homeMsgEl, "Could not copy automatically. Select the address above to copy it.", true);
  }
});

// Welcome
createBtn?.addEventListener("click", () => void handleCreate(welcomePassEl, welcomeMsgEl));
unlockBtn?.addEventListener("click", () => void handleUnlock(welcomePassEl, welcomeMsgEl));
importBtn?.addEventListener("click", () => importFileEl?.click());
importFileEl?.addEventListener("change", () => {
  const file = importFileEl.files?.[0];
  void handleImport(file, importFileEl, importBtn, welcomeBackupStatusEl);
});
skipSetupBtn?.addEventListener("click", () => {
  try { localStorage.setItem(SKIP_KEY, "1"); } catch { /* ignore */ }
  showScreen("home");
});

// Recovery
exportBtn?.addEventListener("click", () => void handleExport(exportBtn, recoveryBackupStatusEl));
recoveryContinueBtn?.addEventListener("click", () => {
  showScreen("home");
});

// Home
createHomeBtn?.addEventListener("click", () => void handleCreate(homePassEl, homeMsgEl));
unlockHomeBtn?.addEventListener("click", () => void handleUnlock(homePassEl, homeMsgEl));
lockBtn?.addEventListener("click", () => void handleLock(homeMsgEl));
exportHomeBtn?.addEventListener("click", () => void handleExport(exportHomeBtn, homeBackupStatusEl));
importHomeBtn?.addEventListener("click", () => importHomeFileEl?.click());
importHomeFileEl?.addEventListener("change", () => {
  const file = importHomeFileEl.files?.[0];
  void handleImport(file, importHomeFileEl, importHomeBtn, homeBackupStatusEl);
});

async function boot() {
  await refreshVaultStatus();
  const skipped = (() => { try { return localStorage.getItem(SKIP_KEY) === "1"; } catch { return false; } })();
  if (hasVault || skipped) {
    showScreen("home");
  } else {
    showScreen("welcome");
  }
}

const initialLoad = load();
void hideLoader(1900);
void initialLoad;
void boot();

