# Local Blockchain Testing Guide (DCAS + Anvil + MetaMask)

This guide covers setting up a local Ethereum test environment with **Anvil**, connecting **MetaMask**, and testing user-signed file registrations on the **DCAS** web application.

---

## 1. Environment & Port Overview

| Component | Local URL / Endpoint | Role |
| :--- | :--- | :--- |
| **DCAS Test App** | `http://127.0.0.1:5001` | Web interface opened in Chrome for uploading and viewing public files. |
| **Anvil RPC Node** | `http://127.0.0.1:8545` | Local JSON-RPC blockchain node (`Chain ID: 31337`) where MetaMask sends transactions. |

> **Note:** Open `http://127.0.0.1:5001` directly in Chrome rather than through a public HTTPS tunnel (such as Cloudflare Tunnel) to avoid browser mixed-content security blocks when MetaMask communicates with your local HTTP RPC endpoint (`127.0.0.1:8545`).

This guide assumes Anvil, the DCAS app, and a registry contract are already running and configured for each other. For startup and deployment steps, follow [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md).

---

## 2. Configure the Anvil Local Network in MetaMask

1. Open the **MetaMask** extension in Chrome and open the network selector dropdown.
2. Click **Add a custom network** and enter the following parameters:
   - **Network name:** `Anvil Local`
   - **Default RPC URL:** `http://127.0.0.1:8545`
   - **Chain ID:** `31337`
   - **Currency symbol:** `ETH`
   - **Block explorer URL:** *(Leave blank)*
3. Before saving, verify the RPC URL is exactly `http://127.0.0.1:8545`. Chain IDs can be reused by different networks, so do not rely on a Chainlist name or warning to identify this local chain.

---

## 3. Import Pre-Funded Anvil Test Accounts

Anvil automatically generates **10 pre-funded accounts** (`(0)` through `(9)`), each initialized with `10,000 ETH` for gas fees.

| Account | Public Wallet Address | Private Key |
| :--- | :--- | :--- |
| **Account (0)** | `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` | `0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80` |
| **Account (1)** | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` | `0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d` |

> **Security Warning:** These default private keys are publicly known. Use them only on your local Anvil chain. Never send real funds to these addresses or use these accounts on a public network; anyone can take funds sent to them.

### Steps to Import an Account
1. In MetaMask, click your active account name at the top -> **Add wallet** (or **Add account or hardware wallet**) -> **Import an account**.
2. Paste one of the private keys above (or copy any key from `(0)`–`(9)` in your running `anvil` terminal output) and click **Import**.
3. Verify the account displays a balance of `10,000 ETH` (or `9,999.999 ETH` after gas) under **Anvil Local**.

---

## 4. Connect MetaMask & Test File Registration

1. Navigate to **`http://127.0.0.1:5001`** in Chrome.
2. Click **Connect Wallet** in the top navigation bar.
3. In the MetaMask connection prompt, verify your imported Anvil account (e.g., `0xf39Fd...92266`) is selected rather than the default unfunded `Account 1`, then click **Connect**.
4. In the **Upload a file** panel, select or drop a test file and submit it.
5. When the MetaMask **Transaction request** popup appears on **Anvil Local**, review the simulated gas fee and click **Confirm**.

### Verification
- Your uploaded file appears in the **Public files** table.
- Your imported wallet address (`0xf39Fd6e51aad8...`) is recorded in the **OWNER** column.

---

## 5. Switching Between Multiple Test Accounts

To test uploading files under a different owner address:
1. Import a second Anvil private key (such as **Account (1)**) into MetaMask.
2. Open the MetaMask extension on the `http://127.0.0.1:5001` tab and switch the connected account to **Imported Account 2**.
3. Refresh `http://127.0.0.1:5001` if needed, confirm the new address appears in the header, and upload another file to verify the new owner address in the Public Library.

## How to Retrieve Accounts and Private Keys from Anvil

When Anvil starts, it prints its generated test accounts and private keys in the terminal where it is running. Copy only the test keys shown for that local Anvil instance. If you restart Anvil, its chain state resets and any deployed contract must be deployed again.

In the startup output, locate the **Available Accounts** and **Private Keys** sections:

```text
Available Accounts
==================

(0) 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 (10000.000000000000000000 ETH)
(1) 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 (10000.000000000000000000 ETH)
(2) 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC (10000.000000000000000000 ETH)
...

Private Keys
==================

(0) 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
(1) 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
(2) 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
...
```