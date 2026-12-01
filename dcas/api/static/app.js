"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const filesBody = $("#files-body");
const nodeGrid = $("#node-grid");
const activityList = $("#activity-list");
const fileDialog = $("#file-dialog");
const toastRegion = $("#toast-region");
const ADMIN_SESSION_KEY = "dcas.admin-token";
const APP_SESSION_KEY = "dcas.app-token";
let allFiles = [];
let allPublicFolders = [];
let selectedFile = null;
let refreshInProgress = false;
let appAuthRejected = false;
let adminAuthorized = false;
let adminConfigured = false;
let chaosEnabled = false;
let networkStatus = null;
let blockchainStatus = null;
let blockchainStatusLoaded = false;
let walletProvider = null;
let walletAddress = "";
let walletChainId = null;
const injectedWallets = new Map();
const walletProvidersWithListeners = new WeakSet();
let dashboardLoaded = false;
const MAX_UPLOAD_BYTES = Number(document.querySelector('meta[name="dcas-max-upload-bytes"]')?.content) || 25 * 1024 * 1024;
const APP_TOKEN_REQUIRED = document.querySelector('meta[name="dcas-app-token-required"]')?.content === "true";

function isPublicWalletApi(path, options) {
  const pathname = new URL(path, window.location.origin).pathname;
  if (
    pathname === "/api/network/status"
    || pathname === "/api/blockchain/status"
    || pathname === "/api/blockchain/confirm"
  ) return true;
  return (
    options.publicWallet === true
    && (pathname === "/api/upload" || pathname === "/api/upload/text")
  );
}

async function api(path, options = {}) {
  const publicWalletRequest = isPublicWalletApi(path, options);
  const requestOptions = { ...options };
  delete requestOptions.publicWallet;
  const headers = new Headers(requestOptions.headers || {});
  if (APP_TOKEN_REQUIRED && !publicWalletRequest) {
    if (appAuthRejected) throw new Error("The app invite code was rejected. Reload the page to try again.");
    let token = window.sessionStorage.getItem(APP_SESSION_KEY);
    if (!token) {
      token = window.prompt("Enter the DCAS app invite code.")?.trim() || "";
      if (!token) throw new Error("An app invite code is required.");
      window.sessionStorage.setItem(APP_SESSION_KEY, token);
    }
    headers.set("X-App-Token", token);
  }
  const response = await fetch(path, { ...requestOptions, headers });
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    if (response.status === 401 && payload?.error === "A valid app invite code is required.") {
      window.sessionStorage.removeItem(APP_SESSION_KEY);
      appAuthRejected = true;
    }
    throw new Error(payload?.error || payload?.message || `Request failed (${response.status})`);
  }
  return payload;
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

function shorten(value, length = 15) {
  if (!value || value.length <= length * 2 + 3) return value || "—";
  return `${value.slice(0, length)}...${value.slice(-length)}`;
}

function showToast(message, isError = false) {
  const toast = node("div", `toast${isError ? " error" : ""}`, message);
  toastRegion.append(toast);
  window.setTimeout(() => toast.remove(), 4200);
}

function adminHeaders() {
  const token = window.sessionStorage.getItem(ADMIN_SESSION_KEY);
  if (!token || !adminAuthorized) throw new Error("Unlock Admin Mode to perform this action.");
  return { "X-Admin-Token": token };
}

function walletAddressLabel(address) {
  return address ? `${address.slice(0, 6)}...${address.slice(-4)}` : "";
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
    providerList.append(node("div", "empty-state", "No injected wallets were detected. Install MetaMask, Rabby, Brave, or Coinbase Wallet, then retry."));
  }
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
    const chainText = blockchainStatus?.enabled
      ? walletOnRegistryChain()
        ? `Connected ${walletAddressLabel(walletAddress)} on chain ${blockchainStatus.chain_id}.`
        : `Connected ${walletAddressLabel(walletAddress)} on chain ${walletChainId ?? "unknown"}. Switch to chain ${blockchainStatus.chain_id} to register.`
      : `Connected ${walletAddressLabel(walletAddress)}. The server blockchain registry is unavailable.`;
    chainStatus.textContent = chainText;
    chainPill.classList.remove("hidden");
    chainPill.textContent = blockchainStatus?.enabled
      ? walletOnRegistryChain()
        ? `Chain ${blockchainStatus.chain_id}`
        : `Wrong chain · ${walletChainId ?? "unknown"}`
      : "Registry unavailable";
    chainPill.classList.toggle("warning", Boolean(blockchainStatus?.enabled && !walletOnRegistryChain()));
    disconnectButton.classList.remove("hidden");
  } else {
    chainStatus.textContent = blockchainStatus?.enabled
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
}

function renderUploadAccess() {
  const prompt = $("#upload-access-prompt");
  const uploadButton = $("#upload-submit");
  const textButton = $("#text-form button[type='submit']");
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
  } else if (!blockchainStatusLoaded) {
    prompt.textContent = "Checking blockchain registry status…";
    prompt.className = "wallet-upload-prompt";
  } else if (walletAddress && blockchainStatus?.enabled && !walletOnRegistryChain()) {
    prompt.textContent = `Switch your connected wallet to chain ${blockchainStatus.chain_id}, or unlock Admin Mode, to register public files.`;
    prompt.className = "wallet-upload-prompt warning";
  } else if (blockchainStatus?.enabled) {
    prompt.textContent = "Connect a browser wallet to register public files, or unlock Admin Mode for the optional server-signed fallback.";
    prompt.className = "wallet-upload-prompt";
  } else {
    prompt.textContent = "Public registration is unavailable because the server has no blockchain registry configured. Browsing, searching, downloading, and verification remain open.";
    prompt.className = "wallet-upload-prompt warning";
  }
  uploadButton.disabled = !mode;
  textButton.disabled = !mode;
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
  throw new Error("The transaction is mined, but the server RPC has not indexed it yet. Retry the upload to sync it.");
}

async function submitUploadForRegistration(path, payload) {
  const mode = uploadRegistrationMode();
  if (!mode) throw new Error("Connect a wallet on the configured network or unlock Admin Mode before uploading.");
  if (mode === "wallet" && !walletOnRegistryChain()) {
    await switchWalletNetwork();
    if (!walletOnRegistryChain()) throw new Error("Switch to the configured registry network before uploading.");
  }
  if (payload instanceof FormData) {
    payload.append("registration_mode", mode);
    if (mode === "wallet") payload.append("wallet_address", walletAddress);
  } else {
    payload.registration_mode = mode;
    if (mode === "wallet") payload.wallet_address = walletAddress;
  }
  const headers = mode === "admin"
    ? adminHeaders()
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
  const confirmed = await syncWalletRegistration(staged.cid, txHash);
  return { ...staged, ...confirmed };
}

window.addEventListener("eip6963:announceProvider", (event) => announceInjectedWallet(event.detail));
window.dispatchEvent(new Event("eip6963:requestProvider"));
registerLegacyInjectedWallets();

function renderAdminState() {
  const toggle = $("#admin-mode-toggle");
  toggle.textContent = adminAuthorized ? "Admin: Active" : "Admin: Locked";
  toggle.setAttribute("aria-pressed", String(adminAuthorized));
  toggle.title = adminAuthorized ? "Open admin session controls" : "Unlock Admin Mode";
  toggle.classList.toggle("active", adminAuthorized);
  $("#admin-unlock-form").classList.toggle("hidden", adminAuthorized);
  $("#admin-active-actions").classList.toggle("hidden", !adminAuthorized);

  if (dashboardLoaded) {
    renderFiles();
    renderPublicFolders();
    if (networkStatus) renderNetwork(networkStatus);
  }
  $("#public-folder-create-form").classList.toggle("hidden", !adminAuthorized);
  $("#public-folder-add-form").classList.toggle("hidden", !adminAuthorized);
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
  $("#admin-dialog").close();
}

function fileWithinUploadLimit(file) {
  if (file.size <= MAX_UPLOAD_BYTES) return true;
  showToast(`This file is larger than the ${formatBytes(MAX_UPLOAD_BYTES)} upload limit.`, true);
  return false;
}

function setLoading(button, loading, label) {
  if (loading) {
    button.dataset.originalLabel = button.textContent;
    button.textContent = label;
    button.disabled = true;
  } else {
    button.textContent = button.dataset.originalLabel || label;
    button.disabled = false;
  }
}

function renderFiles(files = allFiles) {
  filesBody.replaceChildren();
  $("#files-count").textContent = String(allFiles.length);
  const query = $("#search-input").value.trim().toLowerCase();
  const visibleFiles = files.filter((file) => (
    !query || [file.filename, file.cid, file.owner].some((value) => String(value || "").toLowerCase().includes(query))
  ));

  if (!visibleFiles.length) {
    const row = node("tr");
    const cell = node("td", "table-message", query ? "No files match your search." : "No public files stored yet. Upload a file to get started.");
    cell.colSpan = 5;
    row.append(cell);
    filesBody.append(row);
  } else {
    for (const file of visibleFiles) {
      const row = node("tr");
      const fileCell = node("td");
      const fileIdentity = node("div", "file-cell");
      const fileIcon = node("span", "file-icon", "▤");
      fileIcon.setAttribute("aria-hidden", "true");
      const fileText = node("span");
      const fileButton = node("button", "file-link", file.filename || "Unnamed file");
      fileButton.type = "button";
      fileButton.title = file.filename || "";
      fileButton.addEventListener("click", () => openFile(file));
      const cid = node("span", "file-cid", shorten(file.cid, 10));
      cid.title = file.cid || "";
      fileText.append(fileButton, cid);
      fileIdentity.append(fileIcon, fileText);
      fileCell.append(fileIdentity);

      const sizeCell = node("td", "", formatBytes(file.total_size));
      const ownerCell = node("td");
      ownerCell.append(node("span", "owner-pill", file.owner || "system"));
      const dateCell = node("td", "", formatDate(file.created_at));
      const actionsCell = node("td");
      const action = node("button", "row-action", "↗");
      action.type = "button";
      action.setAttribute("aria-label", `View ${file.filename || "file"} details`);
      action.title = "View details and verify";
      action.addEventListener("click", () => openFile(file));
      const rowActions = node("div", "file-row-actions");
      rowActions.append(action);
      if (adminAuthorized) {
        const deleteButton = node("button", "row-action row-action-delete", "Delete");
        deleteButton.type = "button";
        deleteButton.setAttribute("aria-label", `Delete ${file.filename || "file"}`);
        deleteButton.title = "Delete file";
        deleteButton.addEventListener("click", () => deleteFile(file));
        rowActions.append(deleteButton);
      }
      actionsCell.append(rowActions);
      row.append(fileCell, sizeCell, ownerCell, dateCell, actionsCell);
      filesBody.append(row);
    }
  }

  $("#files-summary").textContent = query
    ? `Showing ${visibleFiles.length} of ${allFiles.length} files`
    : `${allFiles.length} ${allFiles.length === 1 ? "file" : "files"} in public library`;
  $("#clear-search").classList.toggle("hidden", !query);
}

function renderPublicFolders() {
  const folderList = $("#public-folder-list");
  const query = $("#public-folder-search").value.trim().toLowerCase();
  const visibleFolders = allPublicFolders.flatMap((folder) => {
    const folderMatches = [folder.name, folder.description]
      .some((value) => String(value || "").toLowerCase().includes(query));
    const matchingFiles = (folder.files || []).filter((file) => (
      [file.filename, file.cid]
        .some((value) => String(value || "").toLowerCase().includes(query))
    ));
    if (query && !folderMatches && !matchingFiles.length) return [];
    return [{
      ...folder,
      visibleFiles: folderMatches || !query ? folder.files || [] : matchingFiles
    }];
  });

  folderList.replaceChildren();
  $("#public-folder-count").textContent = String(allPublicFolders.length);
  if (!visibleFolders.length) {
    folderList.append(node(
      "div",
      "empty-state",
      query ? "No public folders or files match your search." : "No public folders have been created yet."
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
          `${folder.file_count} ${folder.file_count === 1 ? "file" : "files"} · Created ${formatDate(folder.created_at)}`
        )
      );
      heading.append(info);
      if (adminAuthorized) {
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
          if (adminAuthorized) {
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
  for (const folder of allPublicFolders) {
    const option = node("option", "", folder.name);
    option.value = folder.folder_id;
    folderSelect.append(option);
  }
  if (allPublicFolders.some((folder) => folder.folder_id === selectedFolder)) {
    folderSelect.value = selectedFolder;
  }

  const fileSelect = $("#public-folder-file-select");
  const selectedFileCid = fileSelect.value;
  fileSelect.replaceChildren(node("option", "", "Choose a public file"));
  fileSelect.firstChild.value = "";
  for (const file of allFiles) {
    const option = node("option", "", `${file.filename} · ${shorten(file.cid, 7)}`);
    option.value = file.cid;
    fileSelect.append(option);
  }
  if (allFiles.some((file) => file.cid === selectedFileCid)) {
    fileSelect.value = selectedFileCid;
  }
}

async function loadPublicFolders() {
  try {
    const result = await api("/api/folders");
    allPublicFolders = Array.isArray(result.folders) ? result.folders : [];
    renderPublicFolders();
  } catch (error) {
    $("#public-folder-list").replaceChildren(
      node("div", "empty-state", `Could not load public folders: ${error.message}`)
    );
    $("#public-folder-summary").textContent = "Could not load public folders";
  }
}

async function createPublicFolder(event) {
  event.preventDefault();
  const button = event.submitter;
  setLoading(button, true, "Creating…");
  try {
    const result = await api("/api/folders", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminHeaders() },
      body: JSON.stringify({
        name: $("#public-folder-name").value.trim(),
        description: $("#public-folder-description").value.trim()
      })
    });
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
    await api(`/api/folders/${encodeURIComponent(folderId)}/files`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminHeaders() },
      body: JSON.stringify({ cid })
    });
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
    await api(`/api/folders/${encodeURIComponent(folder.folder_id)}/files/${encodeURIComponent(file.cid)}`, {
      method: "DELETE",
      headers: adminHeaders()
    });
    await loadPublicFolders();
    showToast("File removed from the public folder.");
  } catch (error) {
    showToast(`Could not remove file from public folder: ${error.message}`, true);
  }
}

async function deletePublicFolder(folder) {
  if (!window.confirm(`Delete "${folder.name}"? Its files will remain in the public library.`)) return;
  try {
    await api(`/api/folders/${encodeURIComponent(folder.folder_id)}`, {
      method: "DELETE",
      headers: adminHeaders()
    });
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
  $("#stat-replication").textContent = `Replication factor ${status.replication_factor ?? "—"}`;
  $("#stat-storage").textContent = formatBytes(status.total_used_bytes);
  $("#stat-chunks").textContent = `${Number(status.total_chunks_stored) || 0} chunks across all nodes`;
  $("#sidebar-health").textContent = total && online === total ? "All systems go" : `${health}% available`;
  $("#sidebar-node-count").textContent = `${online} online · ${offline} offline`;
  $("#health-bar").style.width = `${health}%`;
  $("#network-summary").textContent = `${online} of ${total} nodes online · ${health}% available`;
  const dot = $(".sidebar-network-heading .status-dot");
  dot.classList.toggle("warning", online > 0 && online < total);
  dot.classList.toggle("offline", total > 0 && online === 0);
  const summaryDot = $(".network-summary .status-dot");
  summaryDot.classList.toggle("warning", online > 0 && online < total);
  summaryDot.classList.toggle("offline", total > 0 && online === 0);

  nodeGrid.replaceChildren();
  const nodes = Array.isArray(status.nodes) ? status.nodes : [];
  if (!nodes.length) {
    nodeGrid.append(node("div", "empty-state", "No storage nodes are configured."));
    return;
  }
  for (const item of nodes) {
    const onlineNode = Boolean(item.is_online);
    const card = node("article", `node-card${onlineNode ? "" : " offline"}`);
    const symbol = node("span", "node-symbol", "◈");
    symbol.setAttribute("aria-hidden", "true");
    const info = node("div", "node-info");
    info.append(
      node("strong", "", item.node_id),
      node("span", "", `${onlineNode ? "Online" : "Offline"} · ${item.chunk_count} ${item.chunk_count === 1 ? "chunk" : "chunks"} · ${formatBytes(item.used_space_bytes)}`)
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
    activityList.append(node("div", "empty-state", "No audit events yet. Upload or verify a file to see activity."));
    return;
  }
  const symbols = { UPLOAD: "↑", VERIFY: "✓", VERIFY_CHUNKS: "▦", VERIFY_MERKLE: "◇", AUDIT: "◎", RETRIEVE: "↓", DELETE: "−" };
  for (const event of logs) {
    const row = node("article", "activity-row");
    const status = String(event.status || "success").toLowerCase();
    const icon = node("span", `activity-symbol${status === "failure" ? " failure" : status === "warning" ? " warning" : ""}`, symbols[event.event_type] || "·");
    icon.setAttribute("aria-hidden", "true");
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

async function loadDashboard() {
  if (refreshInProgress) return;
  refreshInProgress = true;
  try {
    const [fileData, networkData, auditData] = await Promise.all([
      api("/api/files"),
      api("/api/network/status"),
      api("/api/audit-log?limit=8")
    ]);
    allFiles = Array.isArray(fileData.files) ? fileData.files : [];
    networkStatus = networkData;
    dashboardLoaded = true;
    renderFiles();
    await loadPublicFolders();
    renderNetwork(networkData);
    $("#stat-files").textContent = String(fileData.count ?? allFiles.length);
    $("#stat-events").textContent = String(auditData.stats?.total_events ?? "—");
    renderActivity(Array.isArray(auditData.logs) ? auditData.logs : []);
  } catch (error) {
    showToast(`Could not load dashboard: ${error.message}`, true);
    $("#files-summary").textContent = "Could not load public library";
    nodeGrid.replaceChildren(node("div", "empty-state", "Could not load storage node status."));
    activityList.replaceChildren(node("div", "empty-state", "Could not load audit history."));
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
  selectedFile = file;
  $("#file-prompt").textContent = file.name;
  $("#file-hint").textContent = `${formatBytes(file.size)} · Ready to distribute`;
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

async function verifySelectedFile(kind, button) {
  if (!selectedFile?.cid) return;
  const cid = encodeURIComponent(selectedFile.cid);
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
  $("#verify-output").replaceChildren();
  try {
    const result = await api(routes[kind], { method: "POST" });
    const passed = result.status === "PASSED" || result.status === "verified" || result.matches === true;
    const display = node("div", `verify-result${passed ? "" : " fail"}`);
    display.append(
      node("span", "result-mark", passed ? "✓" : "!"),
      node("span", ""),
    );
    const message = display.lastElementChild;
    message.append(
      node("strong", "", `${labels[kind]} ${passed ? "passed" : "failed"}`),
      document.createElement("br"),
      document.createTextNode(result.message || result.status || "Verification completed.")
    );
    if (result.elapsed_ms !== undefined) {
      message.append(document.createElement("br"), document.createTextNode(`Completed in ${Number(result.elapsed_ms).toFixed(1)} ms`));
    }
    $("#verify-output").replaceChildren(display);
    showToast(`${labels[kind]} ${passed ? "passed" : "reported an issue"} for ${selectedFile.filename || "file"}.`, !passed);
    await loadDashboard();
  } catch (error) {
    $("#verify-output").textContent = `${labels[kind]} could not complete: ${error.message}`;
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
  if (!window.confirm(`Delete "${filename}" from the network? This cannot be undone.`)) return;

  try {
    const result = await api(`/api/file/${encodeURIComponent(file.cid)}`, {
      method: "DELETE",
      headers: adminHeaders()
    });
    if (selectedFile?.cid === file.cid && fileDialog.open) fileDialog.close();
    showToast(result.message || `${filename} deleted.`);
    await loadDashboard();
  } catch (error) {
    showToast(`Could not delete ${filename}: ${error.message}`, true);
  }
}

$("#file-input").addEventListener("change", (event) => {
  const [file] = event.target.files;
  if (file) updateSelectedFile(file);
});

const dropzone = $("#dropzone");
for (const eventName of ["dragenter", "dragover"]) {
  dropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropzone.classList.add("drag-over");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  dropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropzone.classList.remove("drag-over");
  });
}
dropzone.addEventListener("drop", (event) => {
  const [file] = event.dataTransfer?.files || [];
  if (file) updateSelectedFile(file);
});

$("#upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = selectedFile || $("#file-input").files[0];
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
    showToast(`${result.filename} stored successfully. CID: ${result.cid}${result.blockchain?.registered_by ? ` Owner: ${walletAddressLabel(result.blockchain.registered_by)}` : ""}`);
    event.target.reset();
    $("#owner-input").value = "system";
    $("#file-prompt").replaceChildren(
      document.createTextNode("Drop a file here, or "),
      node("span", "", "browse")
    );
    $("#file-hint").textContent = "Any file type · Stored across your network";
    selectedFile = null;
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
  const button = event.submitter;
  setLoading(button, true, "Saving…");
  try {
    const result = await submitUploadForRegistration("/api/upload/text", {
      content,
      filename: $("#text-filename").value.trim() || "note.txt",
      owner: $("#owner-input").value.trim() || "system"
    });
    showToast(`${result.filename} stored successfully. CID: ${result.cid}`);
    $("#text-content").value = "";
    await loadDashboard();
  } catch (error) {
    showToast(`Could not save note: ${error.message}`, true);
  } finally {
    setLoading(button, false, "Save note ↗");
    renderUploadAccess();
  }
});

$("#search-input").addEventListener("input", () => renderFiles());
$("#public-folder-search").addEventListener("input", renderPublicFolders);
$("#public-folder-create-form").addEventListener("submit", createPublicFolder);
$("#public-folder-add-form").addEventListener("submit", addPublicFileToFolder);
$("#clear-search").addEventListener("click", (event) => {
  event.preventDefault();
  $("#search-input").value = "";
  renderFiles();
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
$("#refresh-button").addEventListener("click", () => loadDashboard());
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
const adminDialog = $("#admin-dialog");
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

document.querySelectorAll(".nav-link").forEach((link) => {
  link.addEventListener("click", () => {
    document.querySelectorAll(".nav-link").forEach((item) => item.classList.remove("active"));
    link.classList.add("active");
    const icon = link.querySelector(".nav-icon");
    $("#current-section").textContent = link.textContent.replace(icon?.textContent || "", "").trim();
  });
});

initializeAdminMode().finally(() => {
  loadBlockchainStatus();
  loadDashboard();
  window.setInterval(loadDashboard, 30000);
});
