"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const filesGrid = $("#files-grid");
const filesBody = $("#files-body");
const filesTableWrap = $("#files-table-wrap");
const nodeGrid = $("#node-grid");
const activityList = $("#activity-list");
const fileDialog = $("#file-dialog");
const uploadDialog = $("#upload-dialog");
const adminDialog = $("#admin-dialog");
const inspectorPanel = $("#inspector-panel");
const contextMenu = $("#file-context-menu");
const newMenu = $("#new-menu");
const toastRegion = $("#toast-region");

const ADMIN_SESSION_KEY = "dcas.admin-token";
const APP_SESSION_KEY = "dcas.app-token";
const THEME_STORAGE_KEY = "dcas.theme";
const MAX_UPLOAD_BYTES = Number(document.querySelector('meta[name="dcas-max-upload-bytes"]')?.content) || 25 * 1024 * 1024;
const APP_TOKEN_REQUIRED = document.querySelector('meta[name="dcas-app-token-required"]')?.content === "true";
const ACCESS_TOKEN_REQUIRED = document.querySelector('meta[name="dcas-access-token-required"]')?.content === "true";

let allFiles = [];
let allPublicFolders = [];
let selectedFile = null;
let pendingUploadFile = null;
let viewMode = "grid";
let activeNav = "home";
let contextTargetFile = null;
let refreshInProgress = false;
let adminAuthorized = false;
let adminConfigured = false;
let chaosEnabled = false;
let networkStatus = null;
let blockchainStatus = null;
let blockchainStatusLoaded = false;
let walletProvider = null;
let walletAddress = "";
let walletChainId = null;
let dashboardLoaded = false;
let appAuthRejected = false;
let appInviteValidated = false;
const injectedWallets = new Map();
const walletProvidersWithListeners = new WeakSet();

function isPublicWalletApi(path, options) {
  const pathname = new URL(path, window.location.origin).pathname;
  if (
    pathname === "/api/network/status"
    || pathname === "/api/blockchain/status"
    || pathname === "/api/blockchain/confirm"
  ) return true;
  return (
    options.publicWallet === true
    && (
      pathname === "/api/wallet/challenge"
      || pathname === "/api/upload"
      || pathname === "/api/upload/text"
      || /^\/api\/file\/[^/]+$/.test(pathname)
      || pathname === "/api/folders"
      || /^\/api\/folders\/[^/]+(?:\/files(?:\/[^/]+)?)?$/.test(pathname)
    )
  );
}

async function api(path, options = {}) {
  const publicWalletRequest = isPublicWalletApi(path, options);
  const requestOptions = { ...options };
  delete requestOptions.publicWallet;
  const { responseType, ...fetchOptions } = requestOptions;
  const headers = new Headers(requestOptions.headers || {});
  if (APP_TOKEN_REQUIRED && !publicWalletRequest) {
    if (appAuthRejected) throw new Error("The app invite code was rejected. Refresh the dashboard to try again.");
    let token = window.sessionStorage.getItem(APP_SESSION_KEY);
    if (!token) {
      token = window.prompt("Enter the DCAS app invite code.")?.trim() || "";
      if (!token) throw new Error("An app invite code is required.");
      window.sessionStorage.setItem(APP_SESSION_KEY, token);
    }
    headers.set("X-App-Token", token);
  }
  const response = await fetch(path, { ...fetchOptions, headers });
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    if (response.status === 401 && payload?.error === "A valid app invite code is required.") {
      window.sessionStorage.removeItem(APP_SESSION_KEY);
      appAuthRejected = true;
      appInviteValidated = false;
    }
    throw new Error(payload?.error || payload?.message || `Request failed (${response.status})`);
  }
  return responseType === "blob" ? response.blob() : payload;
}

async function downloadFile(cid, filename) {
  try {
    const blob = await api(`/api/download/${encodeURIComponent(cid)}`, {
      responseType: "blob"
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    if (filename) link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  } catch (error) {
    showToast(error.message || "Could not download file.", true);
  }
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = text;
  return element;
}

function formatBytes(bytes) {
  const size = Number(bytes) || 0;
  if (!Number.isFinite(size) || size < 0) return "0 B";
  if (size < 1024) return `${size} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(date);
}

function shorten(value, length = 12) {
  if (!value || value.length <= length * 2 + 3) return value || "—";
  return `${value.slice(0, length)}...${value.slice(-length)}`;
}

function getFileCategory(filename = "") {
  const ext = filename.includes(".") ? filename.split(".").pop().toLowerCase() : "";
  if (["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp"].includes(ext)) return { key: "image", badge: "IMG", cls: "image", ext: ext || "img" };
  if (["mp4", "mov", "avi", "mkv", "mp3", "wav", "ogg"].includes(ext)) return { key: "media", badge: "VID", cls: "media", ext: ext || "media" };
  if (["py", "js", "ts", "json", "csv", "html", "css", "xml", "yml", "yaml", "sql", "bin"].includes(ext)) return { key: "code", badge: "DAT", cls: "code", ext: ext || "data" };
  if (["txt", "md", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"].includes(ext)) return { key: "document", badge: "DOC", cls: "doc", ext: ext || "doc" };
  return { key: "other", badge: "FILE", cls: "other", ext: ext || "file" };
}

function showToast(message, isError = false) {
  const toast = node("div", `toast${isError ? " error" : ""}`, message);
  toastRegion.append(toast);
  window.setTimeout(() => toast.remove(), 4200);
}

function setLoading(button, loading, label) {
  if (!button) return;
  if (loading) {
    button.dataset.originalLabel = button.textContent;
    button.textContent = label;
    button.disabled = true;
  } else {
    button.textContent = button.dataset.originalLabel || label;
    button.disabled = false;
  }
}

function promptForAccessToken(message) {
  let token = window.sessionStorage.getItem("dcas.access-token");
  if (!token) {
    token = window.prompt(message)?.trim() || "";
    if (token) window.sessionStorage.setItem("dcas.access-token", token);
  }
  if (!token) throw new Error("An authorization token is required for this action.");
  return token;
}

function adminHeaders() {
  const token = window.sessionStorage.getItem(ADMIN_SESSION_KEY);
  if (!token || !adminAuthorized) throw new Error("Unlock Admin Mode to perform this action.");
  return { "X-Admin-Token": token };
}

async function ownershipRequestOptions(path, method, body) {
  const bodyText = body === undefined ? "" : JSON.stringify(body);
  const requestOptions = { method };
  if (body !== undefined) {
    requestOptions.headers = { "Content-Type": "application/json" };
    requestOptions.body = bodyText;
  }
  if (adminAuthorized) {
    requestOptions.headers = { ...requestOptions.headers, ...adminHeaders() };
    return requestOptions;
  }
  if (!walletProvider || !walletAddress) {
    throw new Error("Connect the wallet that owns this item, or unlock Admin Mode.");
  }
  const challenge = await api("/api/wallet/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      wallet_address: walletAddress,
      method,
      path,
      body: bodyText
    }),
    publicWallet: true
  });
  const messageHex = `0x${Array.from(
    new TextEncoder().encode(challenge.message),
    (byte) => byte.toString(16).padStart(2, "0")
  ).join("")}`;
  const signature = await walletProvider.request({
    method: "personal_sign",
    params: [messageHex, walletAddress]
  });
  requestOptions.headers = {
    ...requestOptions.headers,
    "X-Wallet-Address": walletAddress,
    "X-Wallet-Nonce": challenge.nonce,
    "X-Wallet-Signature": signature
  };
  requestOptions.publicWallet = true;
  return requestOptions;
}

function accessHeaders() {
  if (!ACCESS_TOKEN_REQUIRED) return {};
  return { "X-Access-Token": promptForAccessToken("Enter the DCAS access token.") };
}

function needsAppInvite() {
  return APP_TOKEN_REQUIRED && !window.sessionStorage.getItem(APP_SESSION_KEY);
}

async function requestAppInvite() {
  if (!APP_TOKEN_REQUIRED || appInviteValidated) return true;
  while (true) {
    let token = window.sessionStorage.getItem(APP_SESSION_KEY);
    if (!token) {
      token = window.prompt("Enter the DCAS app invite code.")?.trim() || "";
      if (!token) return false;
      window.sessionStorage.setItem(APP_SESSION_KEY, token);
    }

    appAuthRejected = false;
    try {
      await api("/api/overview");
      appInviteValidated = true;
      return true;
    } catch (error) {
      if (error.message !== "A valid app invite code is required.") throw error;
      window.sessionStorage.removeItem(APP_SESSION_KEY);
      appAuthRejected = false;
      window.alert("That app invite code was not accepted. Please try again.");
    }
  }
}

function appInviteMessage() {
  return appAuthRejected
    ? "The app invite code was rejected. Select Refresh dashboard to try again."
    : "An app invite code is required. Select Refresh dashboard to enter it and browse this content.";
}

function walletAddressLabel(address) {
  return address ? `${address.slice(0, 6)}...${address.slice(-4)}` : "";
}

function canManageFile(file) {
  return adminAuthorized || Boolean(
    walletAddress
    && file.wallet_owner
    && file.wallet_owner.toLowerCase() === walletAddress.toLowerCase()
  );
}

function canManageFolder(folder) {
  return adminAuthorized || Boolean(
    walletAddress
    && folder.owner
    && folder.owner.toLowerCase() === walletAddress.toLowerCase()
  );
}

function updateOwnershipControls() {
  const canManageOwnItems = adminAuthorized || Boolean(walletAddress);
  $("#public-folder-create-form").classList.toggle("hidden", !canManageOwnItems);
  $("#public-folder-add-form").classList.toggle("hidden", !canManageOwnItems);
}

function walletOnRegistryChain() {
  if (!walletChainId || !blockchainStatus?.enabled || !blockchainStatus.chain_id) return false;
  try {
    return BigInt(walletChainId) === BigInt(blockchainStatus.chain_id);
  } catch {
    return false;
  }
}

function uploadRegistrationMode() {
  if (walletAddress && walletOnRegistryChain()) return "wallet";
  if (adminAuthorized && (!blockchainStatus?.enabled || blockchainStatus.signer_available)) return "admin";
  if (!blockchainStatus?.enabled && ACCESS_TOKEN_REQUIRED) return "access";
  return null;
}

function renderWalletProviders() {
  const providerList = $("#wallet-provider-list");
  if (!providerList) return;
  providerList.replaceChildren();
  for (const [key, wallet] of injectedWallets) {
    const option = node("button", "wallet-provider-option", `Connect ${wallet.info.name || "browser wallet"}`);
    option.type = "button";
    option.addEventListener("click", () => connectWallet(key));
    providerList.append(option);
  }
  if (!providerList.childElementCount) {
    providerList.append(node("div", "empty-state", "No injected wallets detected. Install MetaMask, Rabby, Brave, or Coinbase Wallet, then retry."));
  }
}

function renderUploadAccess() {
  const prompt = $("#upload-access-prompt");
  const uploadButton = $("#upload-submit");
  const textButton = $("#text-submit");
  if (!prompt || !uploadButton || !textButton) return;
  const mode = uploadRegistrationMode();
  if (mode === "wallet") {
    prompt.textContent = `Connected ${walletAddressLabel(walletAddress)}. Public uploads will be registered by your wallet on chain ${blockchainStatus.chain_id}.`;
    prompt.className = "wallet-upload-prompt ready";
  } else if (mode === "admin") {
    prompt.textContent = blockchainStatus?.enabled
      ? "Admin is unlocked. Public uploads will use the server's Admin-signed registry fallback."
      : "Admin is unlocked. Uploads can be stored, but no blockchain registry is configured.";
    prompt.className = "wallet-upload-prompt ready";
  } else if (mode === "access") {
    prompt.textContent = "An access token is required to store files. Uploads will not be registered on-chain.";
    prompt.className = "wallet-upload-prompt";
  } else if (!blockchainStatusLoaded) {
    prompt.textContent = "Checking blockchain registry status…";
    prompt.className = "wallet-upload-prompt";
  } else if (blockchainStatus?.error) {
    prompt.textContent = `Could not check blockchain registry status: ${blockchainStatus.error}`;
    prompt.className = "wallet-upload-prompt warning";
  } else if (walletAddress && blockchainStatus?.enabled && !walletOnRegistryChain()) {
    prompt.textContent = `Switch your connected wallet to chain ${blockchainStatus.chain_id}, or unlock Admin Mode, to register public files.`;
    prompt.className = "wallet-upload-prompt warning";
  } else if (blockchainStatus?.enabled) {
    prompt.textContent = "Connect a browser wallet to register public files, or unlock Admin Mode for the optional server-signed fallback.";
    prompt.className = "wallet-upload-prompt";
  } else {
    prompt.textContent = "Unlock Admin Mode to upload. Browsing, searching, downloading, and verification remain open.";
    prompt.className = "wallet-upload-prompt warning";
  }
  uploadButton.disabled = !mode;
  textButton.disabled = !mode;
}

function renderWalletState() {
  const connectButton = $("#wallet-connect-button");
  if (!connectButton) return;
  connectButton.textContent = walletAddress ? walletAddressLabel(walletAddress) : "Connect Wallet";
  connectButton.title = walletAddress ? `Connected wallet ${walletAddress}. Click for wallet options.` : "Connect an injected EVM wallet";
  const chainStatus = $("#wallet-chain-status");
  const chainPill = $("#wallet-chain-pill");
  const switchButton = $("#wallet-switch-chain");
  const disconnectButton = $("#wallet-disconnect");
  if (walletAddress) {
    chainStatus.textContent = blockchainStatus?.enabled
      ? walletOnRegistryChain()
        ? `Connected ${walletAddressLabel(walletAddress)} on chain ${blockchainStatus.chain_id}.`
        : `Connected ${walletAddressLabel(walletAddress)} on chain ${walletChainId ?? "unknown"}. Switch to chain ${blockchainStatus.chain_id} to register.`
      : blockchainStatus?.error
        ? `Connected ${walletAddressLabel(walletAddress)}. Registry status failed: ${blockchainStatus.error}`
        : `Connected ${walletAddressLabel(walletAddress)}. The server blockchain registry is unavailable.`;
    chainPill.classList.remove("hidden");
    chainPill.textContent = blockchainStatus?.enabled
      ? walletOnRegistryChain()
        ? `Chain ${blockchainStatus.chain_id}`
        : `Wrong chain · ${walletChainId ?? "unknown"}`
      : "Registry unavailable";
    chainPill.classList.toggle("warning", Boolean(blockchainStatus?.enabled && !walletOnRegistryChain()));
    disconnectButton.classList.remove("hidden");
  } else {
    chainStatus.textContent = blockchainStatus?.error
      ? `Registry status could not be loaded: ${blockchainStatus.error}`
      : blockchainStatus?.enabled
        ? `Connect an injected wallet to sign registrations on chain ${blockchainStatus.chain_id}.`
        : "Connect an injected wallet. The server has not configured a blockchain registry yet.";
    chainPill.classList.add("hidden");
    chainPill.textContent = "";
    chainPill.classList.remove("warning");
    disconnectButton.classList.add("hidden");
  }
  switchButton.classList.toggle(
    "hidden",
    !walletAddress || !blockchainStatus?.enabled || walletOnRegistryChain()
  );
  renderWalletProviders();
  renderUploadAccess();
  updateOwnershipControls();
  if (dashboardLoaded) {
    renderFiles();
    renderPublicFolders();
  } else {
    renderPublicFolderSelectors();
  }
}

function announceInjectedWallet(detail) {
  if (!detail?.provider || !detail?.info) return;
  const key = detail.info.uuid || detail.info.rdns || detail.info.name || `wallet-${injectedWallets.size}`;
  for (const [existingKey, existingWallet] of injectedWallets) {
    if (existingWallet.provider !== detail.provider || existingKey === key) continue;
    if (String(existingKey).startsWith("legacy-")) injectedWallets.delete(existingKey);
    else return;
  }
  injectedWallets.set(key, { info: detail.info, provider: detail.provider });
  renderWalletProviders();
}

function registerLegacyInjectedWallets() {
  const ethereum = window.ethereum;
  if (!ethereum) return;
  const providers = Array.isArray(ethereum.providers) ? ethereum.providers : [ethereum];
  for (const [index, provider] of providers.entries()) {
    const name = provider.isRabby
      ? "Rabby"
      : provider.isBraveWallet
        ? "Brave Wallet"
        : provider.isCoinbaseWallet
          ? "Coinbase Wallet"
          : provider.isMetaMask
            ? "MetaMask"
            : `Injected Wallet ${index + 1}`;
    announceInjectedWallet({
      info: { uuid: `legacy-${index}-${name}`, name, rdns: name.toLowerCase().replaceAll(" ", ".") },
      provider
    });
  }
}

async function connectWallet(key) {
  const wallet = injectedWallets.get(key);
  if (!wallet) return;
  try {
    const accounts = await wallet.provider.request({ method: "eth_requestAccounts" });
    if (!Array.isArray(accounts) || !accounts[0]) throw new Error("The wallet did not return an account.");
    walletProvider = wallet.provider;
    walletAddress = accounts[0];
    walletChainId = await walletProvider.request({ method: "eth_chainId" });
    const connectedProvider = walletProvider;
    if (!walletProvidersWithListeners.has(connectedProvider)) {
      connectedProvider.on?.("accountsChanged", (nextAccounts) => {
        if (walletProvider !== connectedProvider) return;
        walletAddress = Array.isArray(nextAccounts) ? nextAccounts[0] || "" : "";
        if (!walletAddress) walletProvider = null;
        renderWalletState();
      });
      connectedProvider.on?.("chainChanged", (nextChainId) => {
        if (walletProvider !== connectedProvider) return;
        walletChainId = nextChainId;
        renderWalletState();
      });
      walletProvidersWithListeners.add(connectedProvider);
    }
    renderWalletState();
    $("#wallet-dialog").close();
    showToast(`Connected ${walletAddressLabel(walletAddress)}.`);
  } catch (error) {
    $("#wallet-chain-status").textContent = `Could not connect wallet: ${error.message}`;
    showToast(`Could not connect wallet: ${error.message}`, true);
  }
}

async function switchWalletNetwork() {
  if (!walletProvider || !blockchainStatus?.enabled) return;
  const targetChainId = BigInt(blockchainStatus.chain_id);
  try {
    await walletProvider.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: `0x${targetChainId.toString(16)}` }]
    });
    walletChainId = `0x${targetChainId.toString(16)}`;
    renderWalletState();
  } catch (error) {
    const message = error.code === 4902
      ? `Chain ${blockchainStatus.chain_id} is not configured in this wallet. Add the network using its trusted RPC details, then retry.`
      : `Could not switch wallet network: ${error.message}`;
    $("#wallet-chain-status").textContent = message;
    showToast(message, true);
  }
}

async function waitForWalletTransaction(txHash) {
  const deadline = Date.now() + 180000;
  while (Date.now() < deadline) {
    const receipt = await walletProvider.request({
      method: "eth_getTransactionReceipt",
      params: [txHash]
    });
    if (receipt) {
      if (BigInt(receipt.status) !== 1n) throw new Error("The wallet registration transaction reverted.");
      return receipt;
    }
    await new Promise((resolve) => window.setTimeout(resolve, 1500));
  }
  throw new Error("The wallet transaction is still pending. You can retry confirmation later.");
}

async function syncWalletRegistration(cid, txHash) {
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const confirmed = await api("/api/blockchain/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      publicWallet: true,
      body: JSON.stringify({ dcas_cid: cid, tx_hash: txHash })
    });
    if (confirmed.status !== "pending") return confirmed;
    await new Promise((resolve) => window.setTimeout(resolve, 1500));
  }
  throw new Error("The transaction is mined, but the server RPC has not indexed it yet. Retry confirmation later.");
}

async function submitUploadForRegistration(path, payload) {
  const mode = uploadRegistrationMode();
  if (!mode) throw new Error("Connect a wallet on the configured network or unlock Admin Mode before uploading.");
  if (mode === "wallet" && !walletOnRegistryChain()) {
    await switchWalletNetwork();
    if (!walletOnRegistryChain()) throw new Error("Switch to the configured registry network before uploading.");
  }
  const registrationMode = mode === "wallet" ? "wallet" : "admin";
  if (payload instanceof FormData) {
    payload.append("registration_mode", registrationMode);
    if (mode === "wallet") payload.append("wallet_address", walletAddress);
  } else {
    payload.registration_mode = registrationMode;
    if (mode === "wallet") payload.wallet_address = walletAddress;
  }
  const headers = mode === "admin"
    ? adminHeaders()
    : mode === "access"
      ? accessHeaders()
      : payload instanceof FormData
        ? {}
        : { "Content-Type": "application/json" };
  const staged = await api(path, {
    method: "POST",
    headers,
    publicWallet: mode === "wallet",
    body: payload instanceof FormData ? payload : JSON.stringify(payload)
  });
  if (mode !== "wallet") return staged;

  const transaction = staged.wallet_registration;
  if (!transaction?.contract_address || !transaction?.data) {
    throw new Error("The server did not return the wallet registration transaction details.");
  }
  const txHash = await walletProvider.request({
    method: "eth_sendTransaction",
    params: [{
      from: walletAddress,
      to: transaction.contract_address,
      data: transaction.data
    }]
  });
  await waitForWalletTransaction(txHash);
  const confirmed = await syncWalletRegistration(staged.cid || transaction.dcas_cid, txHash);
  return { ...staged, ...confirmed };
}

window.addEventListener("eip6963:announceProvider", (event) => announceInjectedWallet(event.detail));
window.dispatchEvent(new Event("eip6963:requestProvider"));
registerLegacyInjectedWallets();

function fileWithinUploadLimit(file) {
  if (file.size <= MAX_UPLOAD_BYTES) return true;
  showToast(`This file is larger than the ${formatBytes(MAX_UPLOAD_BYTES)} upload limit.`, true);
  return false;
}

function renderAdminState() {
  const toggle = $("#admin-mode-toggle");
  toggle.textContent = adminAuthorized ? "Admin: Active" : "Admin: Locked";
  toggle.setAttribute("aria-pressed", String(adminAuthorized));
  toggle.title = adminAuthorized ? "Open admin session controls" : "Unlock Admin Mode";
  toggle.classList.toggle("active", adminAuthorized);
  $("#admin-unlock-form").classList.toggle("hidden", adminAuthorized);
  $("#admin-active-actions").classList.toggle("hidden", !adminAuthorized);

  updateOwnershipControls();

  if (dashboardLoaded) {
    renderFiles();
    renderPublicFolders();
    if (networkStatus) renderNetwork(networkStatus);
    if (selectedFile) renderInspector(selectedFile);
  }
  renderCorruptChunkActions();
  renderUploadAccess();
}

async function validateAdminToken(token, showError = false) {
  const headers = token ? { "X-Admin-Token": token } : {};
  const status = await api("/api/admin/status", { headers });
  adminConfigured = Boolean(status.admin_configured);
  chaosEnabled = Boolean(status.chaos_enabled);
  adminAuthorized = Boolean(token && status.authorized);

  const errorOutput = $("#admin-error");
  if (adminAuthorized) {
    window.sessionStorage.setItem(ADMIN_SESSION_KEY, token);
    errorOutput.textContent = "";
  } else {
    window.sessionStorage.removeItem(ADMIN_SESSION_KEY);
    if (showError) {
      errorOutput.textContent = !adminConfigured
        ? "Server admin token is not configured."
        : token
          ? "Invalid admin token."
          : "Enter the admin token.";
    }
  }
  renderAdminState();
  return adminAuthorized;
}

async function initializeAdminMode() {
  const token = window.sessionStorage.getItem(ADMIN_SESSION_KEY);
  if (!token || (APP_TOKEN_REQUIRED && !window.sessionStorage.getItem(APP_SESSION_KEY))) {
    adminAuthorized = false;
    renderAdminState();
    return;
  }
  try {
    await validateAdminToken(token, Boolean(token));
  } catch (error) {
    window.sessionStorage.removeItem(ADMIN_SESSION_KEY);
    adminAuthorized = false;
    renderAdminState();
    if (token) $("#admin-error").textContent = `Could not verify admin access: ${error.message}`;
  }
}

function lockAdminMode() {
  window.sessionStorage.removeItem(ADMIN_SESSION_KEY);
  adminAuthorized = false;
  $("#admin-error").textContent = "";
  $("#admin-token-input").value = "";
  renderAdminState();
  adminDialog.close();
}

function getFilteredFiles() {
  const query = $("#search-input").value.trim().toLowerCase();
  const typeFilter = $("#filter-type").value;
  const ownerFilter = $("#filter-owner").value;
  const sortBy = $("#sort-by").value;

  const filtered = allFiles.filter((file) => {
    const matchesQuery = !query || [file.filename, file.cid, file.owner].some((v) => String(v || "").toLowerCase().includes(query));
    const category = getFileCategory(file.filename || "");
    const matchesType = typeFilter === "all" || category.key === typeFilter;
    const matchesOwner = ownerFilter === "all" || (file.owner || "system") === ownerFilter;
    return matchesQuery && matchesType && matchesOwner;
  });

  filtered.sort((a, b) => {
    if (sortBy === "name") return String(a.filename || "").localeCompare(String(b.filename || ""));
    if (sortBy === "size") return (Number(b.total_size) || 0) - (Number(a.total_size) || 0);
    return String(b.created_at || "").localeCompare(String(a.created_at || ""));
  });

  return {
    visibleFiles: filtered,
    hasActiveFilter: Boolean(query || typeFilter !== "all" || ownerFilter !== "all")
  };
}

function populateOwnerFilter() {
  const select = $("#filter-owner");
  const current = select.value;
  const owners = Array.from(new Set(allFiles.map((f) => f.owner || "system"))).sort();
  select.replaceChildren(node("option", "", "All owners"));
  select.firstElementChild.value = "all";
  for (const owner of owners) {
    const opt = node("option", "", owner);
    opt.value = owner;
    select.append(opt);
  }
  select.value = owners.includes(current) ? current : "all";
}

function openContextMenu(file, triggerButton) {
  contextTargetFile = file;
  const canDelete = canManageFile(file);
  $("#ctx-delete-divider").classList.toggle("hidden", !canDelete);
  $("#ctx-delete-btn").classList.toggle("hidden", !canDelete);
  const rect = triggerButton.getBoundingClientRect();
  contextMenu.classList.remove("hidden");
  const menuRect = contextMenu.getBoundingClientRect();
  const left = Math.min(window.innerWidth - menuRect.width - 12, Math.max(12, rect.right - menuRect.width));
  const top = Math.min(window.innerHeight - menuRect.height - 12, rect.bottom + 6);
  contextMenu.style.left = `${left}px`;
  contextMenu.style.top = `${top}px`;
}

function closeMenus() {
  contextMenu.classList.add("hidden");
  newMenu.classList.add("hidden");
  $("#new-button").setAttribute("aria-expanded", "false");
}

function selectFile(file, openDrawer = false) {
  selectedFile = file;
  renderFiles();
  renderInspector(file);
  if (openDrawer) toggleInspector(true);
}

function renderFiles() {
  $("#files-count").textContent = String(allFiles.length);
  const { visibleFiles, hasActiveFilter } = getFilteredFiles();
  const query = $("#search-input").value.trim();

  filesGrid.classList.toggle("hidden", viewMode !== "grid");
  filesTableWrap.classList.toggle("hidden", viewMode !== "list");

  filesGrid.replaceChildren();
  filesBody.replaceChildren();

  if (!visibleFiles.length) {
    const emptyText = needsAppInvite()
      ? appInviteMessage()
      : hasActiveFilter
        ? "No files match your current search or filters."
        : "No public files stored yet. Click '+ New' or drop a file anywhere here.";
    filesGrid.append(node("div", "empty-state", emptyText));

    const row = node("tr");
    const cell = node("td", "table-message", emptyText);
    cell.colSpan = 5;
    row.append(cell);
    filesBody.append(row);
  } else {
    for (const file of visibleFiles) {
      const cat = getFileCategory(file.filename || "");
      const isSelected = selectedFile?.cid === file.cid;

      const card = node("article", `file-card${isSelected ? " selected" : ""}`);
      card.addEventListener("click", (event) => {
        if (event.target.closest(".more-btn")) return;
        selectFile(file);
      });
      card.addEventListener("dblclick", () => openFile(file));

      const head = node("div", "file-card-head");
      const badge = node("span", `file-type-badge ${cat.cls}`, cat.badge);
      const name = node("span", "file-card-name", file.filename || "Unnamed file");
      name.title = file.filename || "";
      const more = node("button", "more-btn", "⋮");
      more.type = "button";
      more.setAttribute("aria-label", `Actions for ${file.filename || "file"}`);
      more.addEventListener("click", (event) => {
        event.stopPropagation();
        selectFile(file);
        openContextMenu(file, more);
      });
      head.append(badge, name, more);

      const preview = node("div", "file-card-preview");
      const extPill = node("span", "preview-ext", cat.ext);
      const cidText = node("div", "preview-cid", shorten(file.cid, 11));
      cidText.title = file.cid || "";
      const metaRow = node("div", "preview-meta-row");
      metaRow.append(
        node("span", "", `${formatBytes(file.total_size)}`),
        node("span", "", `${file.owner || "system"} · ${formatDate(file.created_at)}`)
      );
      preview.append(extPill, cidText, metaRow);

      card.append(head, preview);
      filesGrid.append(card);

      const row = node("tr", isSelected ? "selected" : "");
      row.addEventListener("click", (event) => {
        if (event.target.closest("button")) return;
        selectFile(file);
      });
      row.addEventListener("dblclick", () => openFile(file));

      const fileCell = node("td");
      const fileIdentity = node("div", "file-cell");
      const listBadge = node("span", `file-type-badge ${cat.cls}`, cat.badge);
      const fileText = node("span");
      const fileButton = node("button", "file-link", file.filename || "Unnamed file");
      fileButton.type = "button";
      fileButton.addEventListener("click", () => openFile(file));
      const cid = node("span", "file-cid", shorten(file.cid, 10));
      cid.title = file.cid || "";
      fileText.append(fileButton, cid);
      fileIdentity.append(listBadge, fileText);
      fileCell.append(fileIdentity);

      const ownerCell = node("td");
      ownerCell.append(node("span", "owner-pill", file.owner || "system"));
      const sizeCell = node("td", "", formatBytes(file.total_size));
      const dateCell = node("td", "", formatDate(file.created_at));

      const actionsCell = node("td");
      const rowActions = node("div", "file-row-actions");
      const inspectBtn = node("button", "row-action", "Details");
      inspectBtn.type = "button";
      inspectBtn.addEventListener("click", () => openFile(file));
      rowActions.append(inspectBtn);
      if (canManageFile(file)) {
        const deleteButton = node("button", "row-action row-action-delete", "Delete");
        deleteButton.type = "button";
        deleteButton.title = "Delete file";
        deleteButton.addEventListener("click", () => deleteFile(file));
        rowActions.append(deleteButton);
      }
      const rowMore = node("button", "more-btn", "⋮");
      rowMore.type = "button";
      rowMore.setAttribute("aria-label", `More actions for ${file.filename || "file"}`);
      rowMore.addEventListener("click", (event) => {
        event.stopPropagation();
        openContextMenu(file, rowMore);
      });
      rowActions.append(rowMore);
      actionsCell.append(rowActions);

      row.append(fileCell, ownerCell, sizeCell, dateCell, actionsCell);
      filesBody.append(row);
    }
  }

  $("#files-summary").textContent = hasActiveFilter
    ? `Showing ${visibleFiles.length} of ${allFiles.length} files`
    : `${allFiles.length} ${allFiles.length === 1 ? "file" : "files"} in public library`;
  $("#clear-search").classList.toggle("hidden", !query);
  $("#reset-filters").classList.toggle("hidden", !hasActiveFilter);
}

function renderPublicFolders() {
  const folderList = $("#public-folder-list");
  const query = $("#public-folder-search").value.trim().toLowerCase();
  const visibleFolders = allPublicFolders.flatMap((folder) => {
    const folderMatches = [folder.name, folder.description].some((v) => String(v || "").toLowerCase().includes(query));
    const matchingFiles = (folder.files || []).filter((f) => [f.filename, f.cid].some((v) => String(v || "").toLowerCase().includes(query)));
    if (query && !folderMatches && !matchingFiles.length) return [];
    return [{ ...folder, visibleFiles: folderMatches || !query ? folder.files || [] : matchingFiles }];
  });

  folderList.replaceChildren();
  $("#public-folder-count").textContent = String(allPublicFolders.length);
  if (!visibleFolders.length) {
    folderList.append(node(
      "div",
      "empty-state",
      needsAppInvite()
        ? appInviteMessage()
        : query
          ? "No public folders or files match your search."
          : "No public folders have been created yet."
    ));
  } else {
    for (const folder of visibleFolders) {
      const card = node("article", "public-folder-card");
      const heading = node("div", "public-folder-heading");
      const info = node("div");
      info.append(
        node("h3", "public-folder-title", folder.name),
        node("p", "public-folder-description", folder.description || "No description provided."),
        node(
          "div",
          "public-folder-meta",
          `${folder.file_count} ${folder.file_count === 1 ? "file" : "files"} · Created ${formatDate(folder.created_at)}${folder.owner ? ` · Owner ${walletAddressLabel(folder.owner)}` : " · Admin-managed"}`
        )
      );
      heading.append(info);
      if (canManageFolder(folder)) {
        const actions = node("div", "public-folder-admin-actions");
        const deleteButton = node("button", "button button-danger", "Delete folder");
        deleteButton.type = "button";
        deleteButton.addEventListener("click", () => deletePublicFolder(folder));
        actions.append(deleteButton);
        heading.append(actions);
      }
      card.append(heading);

      const files = node("div", "public-folder-files");
      if (!folder.visibleFiles.length) {
        files.append(node(
          "div",
          "empty-state",
          query ? "No files in this folder match your search." : "No files have been added to this folder yet."
        ));
      } else {
        for (const file of folder.visibleFiles) {
          const row = node("div", "public-folder-file");
          const fileInfo = node("div", "public-folder-file-info");
          const openButton = node("button", "public-folder-file-name", file.filename || "Unnamed file");
          openButton.type = "button";
          openButton.addEventListener("click", () => openFile(file));
          const cid = node("span", "public-folder-file-cid", file.cid);
          cid.title = file.cid;
          fileInfo.append(openButton, cid);
          const fileActions = node("div", "public-folder-file-actions");
          const downloadLink = node("a", "", "Download");
          downloadLink.href = `/api/download/${encodeURIComponent(file.cid)}`;
          fileActions.append(downloadLink);
          if (canManageFolder(folder)) {
            const removeButton = node("button", "row-action row-action-delete", "Remove");
            removeButton.type = "button";
            removeButton.addEventListener("click", () => removePublicFolderFile(folder, file));
            fileActions.append(removeButton);
          }
          row.append(fileInfo, fileActions);
          files.append(row);
        }
      }
      card.append(files);
      folderList.append(card);
    }
  }

  $("#public-folder-summary").textContent = query
    ? `Showing ${visibleFolders.length} of ${allPublicFolders.length} folders`
    : `${allPublicFolders.length} ${allPublicFolders.length === 1 ? "public folder" : "public folders"}`;
  renderPublicFolderSelectors();
}

function renderPublicFolderSelectors() {
  const folderSelect = $("#public-folder-select");
  const selectedFolder = folderSelect.value;
  folderSelect.replaceChildren(node("option", "", "Choose a folder"));
  folderSelect.firstChild.value = "";
  for (const folder of allPublicFolders.filter(canManageFolder)) {
    const option = node("option", "", folder.name);
    option.value = folder.folder_id;
    folderSelect.append(option);
  }
  if (allPublicFolders.some((f) => f.folder_id === selectedFolder)) folderSelect.value = selectedFolder;

  const fileSelect = $("#public-folder-file-select");
  const selectedFileCid = fileSelect.value;
  fileSelect.replaceChildren(node("option", "", "Choose a public file"));
  fileSelect.firstChild.value = "";
  for (const file of allFiles.filter(canManageFile)) {
    const option = node("option", "", `${file.filename} · ${shorten(file.cid, 7)}`);
    option.value = file.cid;
    fileSelect.append(option);
  }
  if (allFiles.some((f) => f.cid === selectedFileCid)) fileSelect.value = selectedFileCid;
}

async function loadPublicFolders() {
  try {
    const result = await api("/api/folders");
    allPublicFolders = Array.isArray(result.folders) ? result.folders : [];
    renderPublicFolders();
  } catch (error) {
    $("#public-folder-list").replaceChildren(node("div", "empty-state", `Could not load public folders: ${error.message}`));
    $("#public-folder-summary").textContent = "Could not load public folders";
  }
}

async function createPublicFolder(event) {
  event.preventDefault();
  const button = event.submitter;
  setLoading(button, true, "Creating…");
  try {
    const body = {
      name: $("#public-folder-name").value.trim(),
      description: $("#public-folder-description").value.trim()
    };
    const options = await ownershipRequestOptions("/api/folders", "POST", body);
    const result = await api("/api/folders", options);
    event.target.reset();
    await loadPublicFolders();
    showToast(`Public folder "${result.name}" created.`);
  } catch (error) {
    showToast(`Could not create public folder: ${error.message}`, true);
  } finally {
    setLoading(button, false, "＋ Create folder");
  }
}

async function addPublicFileToFolder(event) {
  event.preventDefault();
  const button = event.submitter;
  setLoading(button, true, "Adding…");
  try {
    const folderId = $("#public-folder-select").value;
    const cid = $("#public-folder-file-select").value;
    const path = `/api/folders/${encodeURIComponent(folderId)}/files`;
    const options = await ownershipRequestOptions(path, "POST", { cid });
    await api(path, options);
    await loadPublicFolders();
    showToast("Public file added to the folder.");
  } catch (error) {
    showToast(`Could not add file to public folder: ${error.message}`, true);
  } finally {
    setLoading(button, false, "Add file to folder");
  }
}

async function removePublicFolderFile(folder, file) {
  if (!window.confirm(`Remove "${file.filename}" from "${folder.name}"? The file will remain in the public library.`)) return;
  try {
    const path = `/api/folders/${encodeURIComponent(folder.folder_id)}/files/${encodeURIComponent(file.cid)}`;
    const options = await ownershipRequestOptions(path, "DELETE");
    await api(path, options);
    await loadPublicFolders();
    showToast("File removed from the public folder.");
  } catch (error) {
    showToast(`Could not remove file from public folder: ${error.message}`, true);
  }
}

async function deletePublicFolder(folder) {
  if (!window.confirm(`Delete "${folder.name}"? Its files will remain in the public library.`)) return;
  try {
    const path = `/api/folders/${encodeURIComponent(folder.folder_id)}`;
    const options = await ownershipRequestOptions(path, "DELETE");
    await api(path, options);
    await loadPublicFolders();
    showToast(`Public folder "${folder.name}" deleted.`);
  } catch (error) {
    showToast(`Could not delete public folder: ${error.message}`, true);
  }
}

function renderNetwork(status) {
  const total = Number(status.total_nodes) || 0;
  const online = Number(status.online_nodes) || 0;
  const offline = Number(status.offline_nodes) || 0;
  const health = total ? Math.round((online / total) * 100) : 0;

  $("#stat-nodes").textContent = `${online} / ${total}`;
  $("#stat-replication").textContent = `RF ${status.replication_factor ?? "—"}`;
  $("#stat-storage").textContent = formatBytes(status.total_used_bytes);
  $("#stat-chunks").textContent = `(${Number(status.total_chunks_stored) || 0} chunks)`;

  $("#sidebar-health").textContent = total && online === total ? "All nodes healthy" : `${health}% nodes online`;
  $("#sidebar-storage-used").textContent = `${formatBytes(status.total_used_bytes)} used`;
  $("#sidebar-node-count").textContent = `${online}/${total} online`;
  $("#health-bar").style.width = `${health}%`;
  $("#network-summary").textContent = `${online} of ${total} nodes online · ${offline} offline`;

  const dot = $(".sidebar-storage .status-dot");
  dot.classList.toggle("warning", online > 0 && online < total);
  dot.classList.toggle("offline", total > 0 && online === 0);

  nodeGrid.replaceChildren();
  const nodes = Array.isArray(status.nodes) ? status.nodes : [];
  if (!nodes.length) {
    nodeGrid.append(node("div", "empty-state", "No storage nodes are configured."));
    return;
  }

  for (const item of nodes) {
    const onlineNode = Boolean(item.is_online);
    const card = node("article", `node-card${onlineNode ? "" : " offline"}`);
    const symbol = node("span", "node-symbol", onlineNode ? "◈" : "⚠");
    const info = node("div", "node-info");
    info.append(
      node("strong", "", item.node_id),
      node("span", "", `${onlineNode ? "Online" : "Offline"} · ${item.chunk_count} chunks · ${formatBytes(item.used_space_bytes)}`)
    );
    card.append(symbol, info);
    if (adminAuthorized && chaosEnabled) {
      const control = node("button", `node-control${onlineNode ? "" : " recover"}`, onlineNode ? "Fail Node" : "Recover Node");
      control.type = "button";
      control.addEventListener("click", () => changeNodeState(item.node_id, onlineNode, control));
      card.append(control);
    }
    nodeGrid.append(card);
  }
}

function renderCorruptChunkActions() {
  const actions = $("#chaos-actions");
  actions.replaceChildren();
  const chunkCount = Number(selectedFile?.chunk_count) || 0;
  if (!adminAuthorized || !chaosEnabled || !selectedFile?.cid || !chunkCount) {
    actions.classList.add("hidden");
    return;
  }
  actions.classList.remove("hidden");
  for (let chunkIndex = 0; chunkIndex < chunkCount; chunkIndex += 1) {
    const button = node("button", "button button-danger", `Corrupt Chunk ${chunkIndex}`);
    button.type = "button";
    button.addEventListener("click", () => corruptChunk(chunkIndex, button));
    actions.append(button);
  }
}

function renderActivity(logs) {
  activityList.replaceChildren();
  if (!logs.length) {
    activityList.append(node(
      "div",
      "empty-state",
      needsAppInvite()
        ? appInviteMessage()
        : "No audit events yet. Upload or verify a file to see activity."
    ));
    return;
  }
  const symbols = { UPLOAD: "↑", VERIFY: "✓", VERIFY_CHUNKS: "▦", VERIFY_MERKLE: "◇", AUDIT: "◎", RETRIEVE: "↓", DELETE: "−" };
  for (const event of logs) {
    const row = node("article", "activity-row");
    const status = String(event.status || "success").toLowerCase();
    const icon = node("span", `activity-symbol${status === "failure" ? " failure" : status === "warning" ? " warning" : ""}`, symbols[event.event_type] || "·");
    const type = node("span", "activity-type", String(event.event_type || "EVENT").replaceAll("_", " "));
    const detailText = event.details || event.filename || event.cid || "Network event";
    const detail = node("span", "activity-detail", detailText);
    detail.title = detailText;
    const date = node("time", "activity-date", formatDate(event.timestamp));
    date.dateTime = event.timestamp || "";
    const badge = node("span", `event-status${status === "failure" ? " failure" : status === "warning" ? " warning" : ""}`, status);
    row.append(icon, type, detail, date, badge);
    activityList.append(row);
  }
}

function renderInspector(file) {
  const body = $("#inspector-body");
  if (!file) {
    $("#inspector-title").textContent = "Workspace details";
    body.replaceChildren();
    const empty = node("div", "inspector-empty");
    empty.append(
      node("div", "inspector-illustration", "▤"),
      node("strong", "", "Select a file to inspect"),
      node("p", "", "Click any file card or row to view its Content ID, SHA-256 fingerprint, Merkle root, and run integrity checks.")
    );
    body.append(empty);
    return;
  }

  $("#inspector-title").textContent = file.filename || "File details";
  body.replaceChildren();
  const list = node("div", "inspector-meta-list");
  const fields = [
    ["Content ID (CID)", file.cid, true],
    ["Size", formatBytes(file.total_size), false],
    ["Chunks", String(file.chunk_count ?? "—"), false],
    ["Owner", file.owner || "system", false],
    ["Added", formatDate(file.created_at), false],
    ["SHA-256", file.hash_digest || "Open Details for full hash", true]
  ];
  for (const [label, value, mono] of fields) {
    const item = node("div", "inspector-item");
    item.append(node("span", "", label), node("strong", mono ? "mono" : "", value || "—"));
    list.append(item);
  }

  const actions = node("div", "inspector-actions");
  const openBtn = node("button", "button button-primary", "Open details & verify");
  openBtn.type = "button";
  openBtn.addEventListener("click", () => openFile(file));

  const dlLink = node("a", "button button-secondary", "↓ Download file");
  dlLink.href = `/api/download/${encodeURIComponent(file.cid)}`;
  dlLink.setAttribute("download", "");

  actions.append(openBtn, dlLink);
  if (canManageFile(file)) {
    const delBtn = node("button", "button button-danger", "Delete file");
    delBtn.type = "button";
    delBtn.addEventListener("click", () => deleteFile(file));
    actions.append(delBtn);
  }
  body.append(list, actions);
}

function toggleInspector(forceState) {
  const shouldOpen = forceState !== undefined ? forceState : inspectorPanel.classList.contains("hidden");
  inspectorPanel.classList.toggle("hidden", !shouldOpen);
  $("#inspector-toggle").setAttribute("aria-pressed", String(shouldOpen));
}

function applyActiveNav(nav) {
  activeNav = nav;
  document.querySelectorAll(".nav-link").forEach((link) => {
    link.classList.toggle("active", link.dataset.nav === nav);
  });

  const titles = {
    home: ["Distributed files.", "Public files are visible to all visitors and can be organized into searchable folders."],
    files: ["Public files", "Browse, search, and verify public content-addressed files."],
    folders: ["Public folders", "Discover curated collections of public files."],
    "hash-check": ["Check file hash", "Compare a local file against public database records."],
    network: ["Storage Nodes", "Monitor node health and fault tolerance across the network."],
    activity: ["Activity", "Audit log of uploads, downloads, and verifications."]
  };
  const [title, subtitle] = titles[nav] || titles.home;
  $("#workspace-title").textContent = title;
  $("#current-section").textContent = subtitle;

  $("#summary-strip").classList.toggle("hidden", nav !== "home");
  $("#files-section").classList.toggle("hidden", nav !== "home" && nav !== "files");
  $("#public-folders").classList.toggle("hidden", nav !== "home" && nav !== "folders");
  $("#hash-check").classList.toggle("hidden", nav !== "home" && nav !== "hash-check");
  $("#network-section").classList.toggle("hidden", nav !== "network");
  $("#activity-section").classList.toggle("hidden", nav !== "home" && nav !== "activity");

  $("#sidebar").classList.remove("open");
  $("#sidebar-backdrop").classList.add("hidden");
}

async function loadDashboard(requestInvite = false) {
  if (refreshInProgress) return;
  if (requestInvite && !(await requestAppInvite())) {
    requestInvite = false;
  }
  refreshInProgress = true;
  try {
    if (needsAppInvite() && !requestInvite) {
      networkStatus = await api("/api/network/status");
      renderNetwork(networkStatus);
      allFiles = [];
      allPublicFolders = [];
      dashboardLoaded = true;
      populateOwnerFilter();
      renderFiles();
      renderPublicFolders();
      renderActivity([]);
      $("#files-count").textContent = "—";
      $("#public-folder-count").textContent = "—";
      $("#stat-files").textContent = "—";
      $("#stat-events").textContent = "—";
      $("#files-summary").textContent = appInviteMessage();
      $("#public-folder-summary").textContent = appInviteMessage();
      return;
    }

    const [fileData, networkData, auditData] = await Promise.all([
      api("/api/files"),
      api("/api/network/status"),
      api("/api/audit-log?limit=12")
    ]);
    allFiles = Array.isArray(fileData.files) ? fileData.files : [];
    networkStatus = networkData;
    dashboardLoaded = true;
    populateOwnerFilter();
    renderFiles();
    await loadPublicFolders();
    renderNetwork(networkData);
    $("#stat-files").textContent = String(fileData.count ?? allFiles.length);
    $("#stat-events").textContent = String(auditData.stats?.total_events ?? "—");
    renderActivity(Array.isArray(auditData.logs) ? auditData.logs : []);

    if (selectedFile) {
      const updated = allFiles.find((f) => f.cid === selectedFile.cid) || null;
      selectedFile = updated;
      renderInspector(updated);
    }
  } catch (error) {
    showToast(`Could not load dashboard: ${error.message}`, true);
    $("#files-summary").textContent = "Could not load public library";
  } finally {
    refreshInProgress = false;
  }
}

async function loadBlockchainStatus() {
  try {
    blockchainStatus = await api("/api/blockchain/status");
  } catch (error) {
    blockchainStatus = { enabled: false, error: error.message };
  } finally {
    blockchainStatusLoaded = true;
    renderWalletState();
  }
}

function updateSelectedFile(file) {
  pendingUploadFile = file;
  $("#file-prompt").textContent = file.name;
  $("#file-hint").textContent = `${formatBytes(file.size)} · Ready to distribute`;
}

function openUploadModal(tab = "file") {
  closeMenus();
  switchUploadTab(tab);
  uploadDialog.showModal();
}

function switchUploadTab(tab) {
  document.querySelectorAll("[data-upload-tab]").forEach((btn) => {
    const active = btn.dataset.uploadTab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  $("#upload-form").classList.toggle("hidden", tab !== "file");
  $("#text-form").classList.toggle("hidden", tab !== "text");
  $("#upload-dialog-title").textContent = tab === "file" ? "Upload file to DCAS" : "Create a text note";
}

async function openFile(file) {
  selectedFile = file;
  renderCorruptChunkActions();
  $("#dialog-title").textContent = file.filename || "File details";
  $("#verify-output").replaceChildren();
  $("#file-details").replaceChildren(node("div", "empty-state", "Loading file details…"));
  $("#download-link").href = `/api/download/${encodeURIComponent(file.cid)}`;
  fileDialog.showModal();
  try {
    const info = await api(`/api/file/${encodeURIComponent(file.cid)}`);
    selectedFile = { ...file, ...info };
    renderCorruptChunkActions();
    renderInspector(selectedFile);
    const details = $("#file-details");
    details.replaceChildren();
    const fields = [
      ["CONTENT ID", info.cid, true],
      ["SIZE", formatBytes(info.total_size), false],
      ["CHUNKS", String(info.chunk_count ?? "—"), false],
      ["OWNER", info.owner || "system", false],
      ["CREATED", formatDate(info.created_at), false],
      ["SHA-256 FINGERPRINT", info.hash_digest, true],
      ["MERKLE ROOT", info.merkle_root, true]
    ];
    for (const [label, value, wide] of fields) {
      const item = node("div", `detail-item${wide ? " wide" : ""}`);
      item.append(node("span", "", label), node("strong", wide ? "mono" : "", value || "—"));
      details.append(item);
    }
  } catch (error) {
    $("#file-details").replaceChildren(node("div", "empty-state", `Could not load file details: ${error.message}`));
  }
}

async function verifySelectedFile(kind, button, targetFile = selectedFile) {
  if (!targetFile?.cid) return;
  const cid = encodeURIComponent(targetFile.cid);
  const routes = {
    full: `/api/verify/${cid}`,
    chunks: `/api/verify/${cid}/chunks`,
    audit: `/api/verify/${cid}/audit`,
    merkle: `/api/verify/${cid}/merkle/0`,
    blockchain: `/api/verify/${cid}/blockchain`,
    ipfs: `/api/verify/${cid}/ipfs`
  };
  const labels = {
    full: "Integrity check",
    chunks: "Chunk verification",
    audit: "Network audit",
    merkle: "Merkle proof",
    blockchain: "Blockchain registry verification",
    ipfs: "IPFS verification"
  };
  setLoading(button, true, "Verifying…");
  if (fileDialog.open) $("#verify-output").replaceChildren();
  try {
    const result = await api(routes[kind], { method: "POST" });
    const passed = result.status === "PASSED"
      || result.status === "verified"
      || result.matches === true;
    if (fileDialog.open) {
      const display = node("div", `verify-result${passed ? "" : " fail"}`);
      display.append(node("span", "result-mark", passed ? "✓" : "!"), node("span", ""));
      const message = display.lastElementChild;
      message.append(
        node("strong", "", `${labels[kind]} ${passed ? "passed" : "failed"}`),
        document.createElement("br"),
        document.createTextNode(result.message || "Verification completed.")
      );
      if (result.elapsed_ms !== undefined) {
        message.append(document.createElement("br"), document.createTextNode(`Completed in ${Number(result.elapsed_ms).toFixed(1)} ms`));
      }
      $("#verify-output").replaceChildren(display);
    }
    showToast(`${labels[kind]} ${passed ? "passed" : "reported an issue"} for ${targetFile.filename || "file"}.`, !passed);
    await loadDashboard();
  } catch (error) {
    if (fileDialog.open) $("#verify-output").textContent = `${labels[kind]} could not complete: ${error.message}`;
    showToast(error.message, true);
  } finally {
    setLoading(button, false, "Verifying…");
  }
}

async function changeNodeState(nodeId, isOnline, button) {
  setLoading(button, true, "Updating…");
  try {
    const action = isOnline ? "fail" : "recover";
    const result = await api(`/api/network/${action}/${encodeURIComponent(nodeId)}`, {
      method: "POST",
      headers: adminHeaders()
    });
    showToast(result.message || `${nodeId} updated.`);
    await loadDashboard();
  } catch (error) {
    showToast(`Could not update ${nodeId}: ${error.message}`, true);
  } finally {
    setLoading(button, false, isOnline ? "Fail Node" : "Recover Node");
  }
}

async function corruptChunk(chunkIndex, button) {
  if (!selectedFile?.cid) return;
  setLoading(button, true, "Corrupting…");
  try {
    const result = await api(
      `/api/simulate/corrupt/${encodeURIComponent(selectedFile.cid)}/${chunkIndex}`,
      { method: "POST", headers: adminHeaders() }
    );
    showToast(result.message || `Chunk ${chunkIndex} corrupted.`);
    await loadDashboard();
  } catch (error) {
    showToast(`Could not corrupt chunk ${chunkIndex}: ${error.message}`, true);
  } finally {
    setLoading(button, false, `Corrupt Chunk ${chunkIndex}`);
  }
}

async function deleteFile(file) {
  const filename = file.filename || "this file";
  if (!window.confirm(`Delete "${filename}" from DCAS storage? This cannot be undone. Its on-chain registration record will remain.`)) return;

  try {
    const path = `/api/file/${encodeURIComponent(file.cid)}`;
    const options = await ownershipRequestOptions(path, "DELETE");
    const result = await api(path, options);
    if (selectedFile?.cid === file.cid) {
      selectedFile = null;
      renderInspector(null);
      if (fileDialog.open) fileDialog.close();
    }
    showToast(result.message || `${filename} deleted.`);
    await loadDashboard();
  } catch (error) {
    showToast(`Could not delete ${filename}: ${error.message}`, true);
  }
}

// ── Event Listeners ──
$("#new-button").addEventListener("click", (event) => {
  event.stopPropagation();
  const isOpen = !newMenu.classList.contains("hidden");
  closeMenus();
  if (!isOpen) {
    newMenu.classList.remove("hidden");
    $("#new-button").setAttribute("aria-expanded", "true");
  }
});

document.querySelectorAll("[data-open-upload]").forEach((btn) => {
  btn.addEventListener("click", () => openUploadModal(btn.dataset.openUpload));
});

document.querySelectorAll("[data-upload-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchUploadTab(btn.dataset.uploadTab));
});

$("#close-upload-dialog").addEventListener("click", () => uploadDialog.close());
$("#cancel-upload").addEventListener("click", () => uploadDialog.close());
$("#cancel-text").addEventListener("click", () => uploadDialog.close());
uploadDialog.addEventListener("click", (event) => {
  if (event.target === uploadDialog) uploadDialog.close();
});

$("#file-input").addEventListener("change", (event) => {
  const [file] = event.target.files;
  if (file) updateSelectedFile(file);
});

const modalDropzone = $("#modal-dropzone");
for (const eventName of ["dragenter", "dragover"]) {
  modalDropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    modalDropzone.classList.add("drag-over");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  modalDropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    modalDropzone.classList.remove("drag-over");
  });
}
modalDropzone.addEventListener("drop", (event) => {
  const [file] = event.dataTransfer?.files || [];
  if (file) updateSelectedFile(file);
});

const workspaceSurface = $("#dropzone");
const dropOverlay = $("#drop-overlay");
let dragDepth = 0;
workspaceSurface.addEventListener("dragenter", (event) => {
  if (!event.dataTransfer?.types?.includes("Files")) return;
  event.preventDefault();
  dragDepth += 1;
  dropOverlay.classList.remove("hidden");
});
workspaceSurface.addEventListener("dragover", (event) => {
  if (!event.dataTransfer?.types?.includes("Files")) return;
  event.preventDefault();
});
workspaceSurface.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) dropOverlay.classList.add("hidden");
});
workspaceSurface.addEventListener("drop", (event) => {
  if (!event.dataTransfer?.files?.length) return;
  event.preventDefault();
  dragDepth = 0;
  dropOverlay.classList.add("hidden");
  updateSelectedFile(event.dataTransfer.files[0]);
  openUploadModal("file");
});

$("#upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = pendingUploadFile || $("#file-input").files[0];
  if (!file) {
    showToast("Choose a file before uploading.", true);
    return;
  }
  if (!fileWithinUploadLimit(file)) return;
  const button = $("#upload-submit");
  setLoading(button, true, "Distributing file…");
  try {
    const formData = new FormData();
    formData.append("file", file, file.name);
    formData.append("owner", $("#owner-input").value.trim() || "system");
    formData.append("tags", JSON.stringify($("#tags-input").value.split(",").map((tag) => tag.trim()).filter(Boolean)));
    const result = await submitUploadForRegistration("/api/upload", formData);
    showToast(`${result.filename} uploaded. CID: ${shorten(result.cid, 10)}${result.blockchain?.registered_by ? ` Owner: ${walletAddressLabel(result.blockchain.registered_by)}` : ""}`);
    event.target.reset();
    $("#owner-input").value = "system";
    $("#file-prompt").replaceChildren(
      document.createTextNode("Drop a file here, or "),
      node("span", "", "browse from computer")
    );
    $("#file-hint").textContent = "Any file type · Automatically split and replicated";
    pendingUploadFile = null;
    uploadDialog.close();
    $("#search-input").value = "";
    $("#filter-type").value = "all";
    $("#filter-owner").value = "all";
    applyActiveNav("files");
    await loadDashboard();
  } catch (error) {
    showToast(`Upload failed: ${error.message}`, true);
  } finally {
    setLoading(button, false, "＋ Add file to network");
    renderUploadAccess();
  }
});

$("#text-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const content = $("#text-content").value;
  if (!content.trim()) {
    showToast("Enter some text before saving your note.", true);
    return;
  }
  const button = $("#text-submit");
  setLoading(button, true, "Saving…");
  try {
    const result = await submitUploadForRegistration("/api/upload/text", {
      content,
      filename: $("#text-filename").value.trim() || "note.txt",
      owner: $("#text-owner").value.trim() || "system"
    });
    showToast(`${result.filename} saved. CID: ${shorten(result.cid, 10)}`);
    $("#text-content").value = "";
    uploadDialog.close();
    await loadDashboard();
  } catch (error) {
    showToast(`Could not save note: ${error.message}`, true);
  } finally {
    setLoading(button, false, "Save note ↗");
    renderUploadAccess();
  }
});

$("#hash-check-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = $("#hash-check-file").files[0];
  if (!file) {
    showToast("Choose a file to check.", true);
    return;
  }
  const button = $("#hash-check-submit");
  setLoading(button, true, "Checking…");
  const output = $("#hash-check-output");
  output.replaceChildren();
  try {
    const formData = new FormData();
    formData.append("file", file, file.name);
    const result = await api("/api/check-hash", { method: "POST", body: formData });
    const display = node("div", `hash-check-result${result.matched ? " match" : " no-match"}`);
    display.append(
      node("strong", "", result.matched ? "Exact hash match found" : "No exact hash match"),
      node(
        "p",
        "",
        result.matched
          ? `${result.filename} matches ${result.matches.length} public database record${result.matches.length === 1 ? "" : "s"}.`
          : `No public database record has the same content as ${result.filename}.`
      )
    );
    if (result.matched) {
      for (const match of result.matches) {
        const record = node("div", "hash-check-record");
        record.append(
          node("strong", "", match.filename || "Unnamed file"),
          node("span", "", `${match.algorithm}: ${match.hash_digest}`),
          node("span", "mono", `CID: ${match.cid}`)
        );
        display.append(record);
      }
    } else {
      const digest = result.hashes?.sha256;
      if (digest) display.append(node("code", "mono", `SHA-256: ${digest}`));
    }
    output.replaceChildren(display);
  } catch (error) {
    output.textContent = `Hash check could not complete: ${error.message}`;
    showToast(error.message, true);
  } finally {
    setLoading(button, false, "Check database hash");
  }
});

$("#search-input").addEventListener("input", () => renderFiles());
$("#public-folder-search").addEventListener("input", renderPublicFolders);
$("#public-folder-create-form").addEventListener("submit", createPublicFolder);
$("#public-folder-add-form").addEventListener("submit", addPublicFileToFolder);
$("#filter-type").addEventListener("change", () => renderFiles());
$("#filter-owner").addEventListener("change", () => renderFiles());
$("#sort-by").addEventListener("change", () => renderFiles());

$("#clear-search").addEventListener("click", () => {
  $("#search-input").value = "";
  renderFiles();
});
$("#reset-filters").addEventListener("click", () => {
  $("#search-input").value = "";
  $("#filter-type").value = "all";
  $("#filter-owner").value = "all";
  renderFiles();
});

document.querySelectorAll("[data-view-mode]").forEach((btn) => {
  btn.addEventListener("click", () => {
    viewMode = btn.dataset.viewMode;
    document.querySelectorAll("[data-view-mode]").forEach((b) => {
      const active = b.dataset.viewMode === viewMode;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    renderFiles();
  });
});

$("#inspector-toggle").addEventListener("click", () => toggleInspector());
$("#inspector-btn").addEventListener("click", () => toggleInspector());
$("#close-inspector").addEventListener("click", () => toggleInspector(false));

$("#wallet-connect-button").addEventListener("click", async () => {
  if (!injectedWallets.size) {
    window.dispatchEvent(new Event("eip6963:requestProvider"));
    registerLegacyInjectedWallets();
    await new Promise((resolve) => window.setTimeout(resolve, 300));
  }
  renderWalletProviders();
  $("#wallet-dialog").showModal();
});
$(".wallet-dialog-close").addEventListener("click", () => $("#wallet-dialog").close());
$("#wallet-switch-chain").addEventListener("click", switchWalletNetwork);
$("#wallet-disconnect").addEventListener("click", () => {
  walletProvider = null;
  walletAddress = "";
  walletChainId = null;
  renderWalletState();
  $("#wallet-dialog").close();
  showToast("Wallet disconnected from this DCAS page.");
});

$("#refresh-button").addEventListener("click", () => loadDashboard(true));
$("#admin-mode-toggle").addEventListener("click", () => {
  $("#admin-token-input").value = "";
  renderAdminState();
  adminDialog.showModal();
  if (!adminAuthorized) $("#admin-token-input").focus();
});
$("#admin-unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = $("#admin-token-input").value.trim();
  const unlockButton = $("#admin-unlock-button");
  setLoading(unlockButton, true, "Checking…");
  $("#admin-error").textContent = "";
  try {
    if (await validateAdminToken(token, true)) {
      $("#admin-token-input").value = "";
      adminDialog.close();
    }
  } catch (error) {
    window.sessionStorage.removeItem(ADMIN_SESSION_KEY);
    adminAuthorized = false;
    renderAdminState();
    $("#admin-error").textContent = `Could not verify admin access: ${error.message}`;
  } finally {
    setLoading(unlockButton, false, "Unlock");
  }
});
$("#admin-cancel-button").addEventListener("click", () => adminDialog.close());
$("#admin-active-cancel-button").addEventListener("click", () => adminDialog.close());
$("#admin-lock-button").addEventListener("click", lockAdminMode);

$(".close-dialog").addEventListener("click", () => fileDialog.close());
fileDialog.addEventListener("click", (event) => {
  if (event.target === fileDialog) fileDialog.close();
});
$(".dialog-actions").addEventListener("click", (event) => {
  const button = event.target.closest("[data-verify]");
  if (button) verifySelectedFile(button.dataset.verify, button);
});

contextMenu.addEventListener("click", async (event) => {
  const btn = event.target.closest("[data-ctx-action]");
  if (!btn || !contextTargetFile) return;
  const target = contextTargetFile;
  const action = btn.dataset.ctxAction;
  closeMenus();
  if (action === "details") openFile(target);
  if (action === "download") downloadFile(target.cid, target.filename);
  if (action === "verify") verifySelectedFile("full", null, target);
  if (action === "copy-cid") {
    try {
      await navigator.clipboard.writeText(target.cid || "");
      showToast("Content ID copied to clipboard.");
    } catch {
      showToast(`CID: ${target.cid}`);
    }
  }
  if (action === "delete") deleteFile(target);
});

document.addEventListener("click", (event) => {
  const downloadLink = event.target.closest('a[href^="/api/download/"]');
  if (downloadLink) {
    event.preventDefault();
    const downloadPath = new URL(downloadLink.href, window.location.origin).pathname;
    const cid = decodeURIComponent(downloadPath.slice("/api/download/".length));
    downloadFile(cid, downloadLink.download);
    return;
  }
  if (!event.target.closest("#file-context-menu") && !event.target.closest("#new-menu") && !event.target.closest("#new-button")) {
    closeMenus();
  }
});

document.querySelectorAll(".nav-link").forEach((link) => {
  link.addEventListener("click", (event) => {
    event.preventDefault();
    applyActiveNav(link.dataset.nav || "home");
  });
});

$("#summary-nodes-btn").addEventListener("click", () => applyActiveNav("network"));

$("#mobile-menu-btn").addEventListener("click", () => {
  $("#sidebar").classList.add("open");
  $("#sidebar-backdrop").classList.remove("hidden");
});
$("#sidebar-backdrop").addEventListener("click", () => {
  $("#sidebar").classList.remove("open");
  $("#sidebar-backdrop").classList.add("hidden");
});

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  const themeMeta = document.querySelector('meta[name="theme-color"]');
  if (themeMeta) themeMeta.setAttribute("content", isDark ? "#0a0a0a" : "#ffffff");
  const toggle = $("#theme-toggle");
  if (toggle) {
    toggle.textContent = isDark ? "☀ Light" : "☾ Night";
    toggle.setAttribute("aria-pressed", String(isDark));
    toggle.title = isDark ? "Switch to Light Mode" : "Switch to Night Mode";
  }
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, isDark ? "dark" : "light");
  } catch {
    // Ignore storage errors
  }
}

$("#theme-toggle")?.addEventListener("click", () => {
  const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  applyTheme(current === "dark" ? "light" : "dark");
});

applyTheme(window.localStorage.getItem(THEME_STORAGE_KEY) || "light");
applyActiveNav("home");
Promise.all([initializeAdminMode(), loadBlockchainStatus()]).finally(() => {
  renderWalletState();
  loadDashboard(true);
  window.setInterval(loadDashboard, 30000);
});
