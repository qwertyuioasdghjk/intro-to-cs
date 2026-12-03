# DCAS Installation Guide (Windows)

This guide covers the tools you may need to run DCAS on Windows. The core dashboard needs Python and the packages in `requirements.txt`. Kubo/IPFS is optional. For regular, wallet-owned public uploads (not Admin uploads), a blockchain registry and a connected browser wallet are required. Anvil is the local testing option; it is not required when using another configured EVM network.

## What to install

| Tool | Required? | Used for |
| --- | --- | --- |
| Python 3.11–3.13 | Yes | Running the Flask API and storage network. Python 3.13 is used by this project environment. |
| DCAS Python packages | Yes | Installed from `requirements.txt`. |
| Kubo (`ipfs`) | Optional | Pinning encrypted file envelopes to IPFS. |
| Foundry (`forge`, `anvil`) | Optional for basic/Admin use; needed for the local registry setup in this guide | `forge` deploys the registry; `anvil` runs the local test chain. |
| MetaMask or another supported browser wallet | Required for regular wallet-owned public uploads; optional for browsing/Admin-only use | Signing file registrations on the configured EVM chain. |
| Git | Optional | Cloning the project or using some Foundry commands. It is not needed if you already have the project files. |

You do not need Node.js to run the DCAS dashboard.

## Which setup do I need?

- **Browse, download, or use Admin Mode:** the blockchain registry is not required. Kubo is also optional.
- **Upload a public file as a regular wallet owner:** the server must have a blockchain RPC URL, chain ID, and deployed DCAS registry contract configured. Connect a browser wallet on that chain and approve the registration transaction. Until it is confirmed, the upload remains staged and hidden from Public Files.
- **Test wallet-owned uploads on one computer:** use Anvil for the local chain, deploy the contract with Foundry's `forge`, and connect MetaMask (or another supported browser wallet). Kubo is optional.
- **Use a non-local EVM network:** configure the server to use that network's RPC and deployed registry, then connect a wallet on the same chain. Anvil is not needed. Never use Anvil's default development key on a public network.

Admin uploads follow a separate authorization path and can be stored without an on-chain user-owner record, subject to the server's configuration.

## 1. Install Python and DCAS packages

1. Download Python from [python.org](https://www.python.org/downloads/windows/). Python 3.13 is a tested choice for this project; use a 64-bit installer on a typical 64-bit Windows computer.
2. In the installer, enable **Add python.exe to PATH**.
3. Open a new PowerShell terminal in the project directory (the directory containing `requirements.txt`) and verify Python:

   ```powershell
   py -3.13 --version
   ```

4. Create a virtual environment and install the project dependencies:

   ```powershell
   py -3.13 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

5. Start DCAS:

   ```powershell
   .\.venv\Scripts\python.exe -m dcas.run_server
   ```

   Open `http://127.0.0.1:5000`. Stop the server with **Ctrl+C** in its terminal.

If `py -3.13` is not recognized, install the Python launcher from the Python installer or use the full path to your Python executable.

## 2. Install Kubo for optional IPFS storage

Kubo is optional. DCAS can still store and serve files across its storage nodes without it.

1. Open the official [Kubo installation guide](https://docs.ipfs.tech/install/command-line/) and download the latest Windows binary from [dist.ipfs.tech](https://dist.ipfs.tech/#kubo). Choose the Windows archive that matches your computer (usually Windows amd64).
2. Extract the archive. Locate `ipfs.exe` and place it in a stable folder, for example `%USERPROFILE%\Tools\Kubo`.
3. Add the folder containing `ipfs.exe` to your Windows **User PATH** (Settings → System → About → Advanced system settings → Environment Variables). Open a new PowerShell terminal and verify:

   ```powershell
   ipfs version
   ```

4. Initialize the local Kubo repository once, then start the daemon:

   ```powershell
   ipfs init
   ipfs daemon
   ```

   Keep this terminal open while DCAS uses Kubo. The local Kubo API defaults to `http://127.0.0.1:5001`. In another terminal, confirm the daemon is reachable:

   ```powershell
   ipfs id
   ```

5. To enable Kubo for DCAS, set this environment variable in the same terminal where you start the DCAS server:

   ```powershell
   $env:DCAS_IPFS_API_URL = "http://127.0.0.1:5001"
   .\.venv\Scripts\python.exe -m dcas.run_server --port 5002
   ```

   Then check `http://127.0.0.1:5002/api/ipfs/status`.

**Port note:** Kubo uses port `5001` for its API. The blockchain walkthrough also uses `5001` for the DCAS web app when Kubo is not running. If you run both services on one computer, give DCAS another free port (the example above uses `5002`). Keep Kubo bound to loopback; do not expose its API to the public internet.

For storage limits, peer configuration, and how DCAS pins encrypted envelopes, see [DECENTRALIZED_STORAGE.md](./DECENTRALIZED_STORAGE.md).

## 3. Install Foundry for optional blockchain testing

Foundry provides `forge` for deploying/testing contracts and `anvil` for a local development blockchain. Its official installer supports Windows PowerShell.

1. Open PowerShell and install the official `foundryup` launcher:

   ```powershell
   $bin = "$env:USERPROFILE\.foundry\bin"
   New-Item -ItemType Directory -Force -Path $bin | Out-Null
   Invoke-WebRequest https://github.com/foundry-rs/foundryup/releases/latest/download/foundryup_win32_amd64.exe -OutFile "$bin\foundryup.exe"
   $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
   if ($userPath -notlike "*$bin*") {
       [Environment]::SetEnvironmentVariable("Path", "$userPath;$bin", "User")
   }
   $env:Path = "$bin;$env:Path"
   foundryup
   ```

2. Verify the tools:

   ```powershell
   forge --version
   anvil --version
   ```

If PowerShell says the commands are not found, close and reopen the terminal so it reloads your User PATH.

### Start a local Anvil chain

From the project directory, start Anvil and keep its terminal open:

```powershell
anvil --host 127.0.0.1 --port 8545 --chain-id 31337
```

Anvil is a local simulated blockchain at `http://127.0.0.1:8545`, Chain ID `31337`. Its pre-funded accounts use public test keys and fake ETH with no real-world value. **Never send real funds to Anvil's default keys or use those keys on a public network.** Stopping Anvil resets its temporary chain and deployed contracts.

Continue with [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) to deploy the DCAS registry, configure the app, and connect MetaMask.

### Automate local registry setup (Windows)

Open PowerShell and enter the full path to the project folder that contains `setup-dcas.ps1`. This avoids assuming a particular Windows username or drive:

```powershell
$projectPath = Read-Host "Enter the full path to your DCAS project folder"
Set-Location -LiteralPath $projectPath
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-dcas.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-dcas.ps1
```

Run the first command to preview the setup. If the plan looks correct, run the second command. Do not type the PowerShell prompt characters (such as `PS>` or `>>`).

For example, if the project folder is `D:\Code\Project-blockchain\intro_to_cs_1\intro-to-cs`, enter that path when PowerShell asks for it. If you placed the project somewhere else, enter that folder's path instead.

The script starts Anvil if needed, deploys the contract, updates the blockchain settings in `.env` without replacing existing tokens, and launches `Start-DCAS-Host.bat` by default. It requires Foundry and, when host launch is enabled, `cloudflared`. Stop an already running host before setup so it can load the updated `.env`.

#### What Anvil and Forge do

The setup runs these steps in order:

1. **Anvil** provides the local test blockchain at the configured RPC URL, normally `http://127.0.0.1:8545` on chain `31337`. If that port is already listening, the script reuses the service only if its chain ID matches the configuration.
2. **Forge** runs `forge create --broadcast` with the configured deployer key. This sends a deployment transaction to the active chain; it is not just a compile or preview. The script reads the deployed contract address from Forge's output and checks that contract code exists on the chain.
3. The script writes the RPC URL, chain ID, new contract address, host port, and IPFS setting to `.env`, preserving unrelated existing settings such as the app invite and admin tokens.
4. If `launch_host_after_setup` is `true`, it launches the DCAS host, which starts the web app and Cloudflare Tunnel, then checks the local blockchain-status endpoint.

The `-WhatIf` command only shows the planned configuration and performs none of these actions. Each real run deploys a new contract, even when reusing an already-running Anvil chain. If Anvil is stopped and restarted, its temporary chain and previous deployment are lost, so run setup again to deploy a fresh contract. Keep Anvil running while testing wallet uploads.

Set `host_port` in `dcas-setup.json` to choose the local DCAS port (the default is `5002`). The host launcher and Cloudflare Tunnel will both use this port. The Cloudflare Quick Tunnel still generates a temporary random public URL; choosing a local port does not make that public URL stable.

IPFS pinning is disabled by default (`ipfs.enabled: false`), so no Kubo API port or credentials are needed. To enable it, start local Kubo and set `ipfs.enabled` to `true`; the configured API must be a loopback Kubo endpoint that does not require authentication. The script writes its URL to `DCAS_IPFS_API_URL` and rejects collisions with the DCAS host and Anvil ports.

`dcas-setup.json` and `.env` are Git-ignored. The default deployer key is Anvil's public Account #0 test key: use it only on the local Anvil chain, never with real funds or a public network. If Anvil is restarted, its chain and contract are reset; rerun setup to deploy a fresh registry.

### After setup: connect MetaMask and test an upload

1. Keep the Anvil and `Start-DCAS-Host` windows open. In the host window, copy the **Server URL** and **App Invite Code**. Do not share the Admin Token.
2. On the same computer as Anvil, open `http://127.0.0.1:5002` (or use the `host_port` value from `dcas-setup.json`). If DCAS asks for an app invite code, enter the one printed by the host. To use [DCAS.exe](./dist/DCAS.exe), enter the printed Server URL and App Invite Code when it prompts.
3. In MetaMask, add or select the local Anvil network:
   - RPC URL: `http://127.0.0.1:8545`
   - Chain ID: `31337`
   - Currency symbol: `ETH`
4. Import Anvil **Account #0** into a development-only MetaMask account using the private key printed in the Anvil window. Confirm MetaMask is switched to Chain ID `31337`.
5. In DCAS, choose **Connect Wallet** and select that account. Upload a non-sensitive **public test file** and approve the transaction in MetaMask.
6. After the transaction is confirmed, open **Public files**. The uploaded file should appear with the connected wallet address in the **OWNER** column.

The Cloudflare URL is useful for opening DCAS from another device, but the local Anvil RPC address `127.0.0.1:8545` only reaches Anvil on the current computer. For this local-chain wallet test, use a browser and MetaMask on the same computer as Anvil. Do not expose Anvil's unauthenticated RPC publicly or use its default test key on a public network.

## 4. Install MetaMask for browser wallet testing

MetaMask is only needed if you want to test wallet-signed registration through the browser.

1. Download the extension through the official [MetaMask download page](https://metamask.io/download/), which links to the browser's extension store.
2. Open the DCAS local Anvil instructions in [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) and add the custom Anvil network:
   - RPC URL: `http://127.0.0.1:8545`
   - Chain ID: `31337`
   - Currency symbol: `ETH`
3. Import an Anvil test account only into a development wallet used for this local chain.

Anvil's well-known private keys are public and disposable. Never import one into a wallet containing real funds, and never enter a real Secret Recovery Phrase or private key into DCAS.

## Service and port quick reference

| Service | Default address | Purpose |
| --- | --- | --- |
| DCAS web app | `http://127.0.0.1:5000` | Dashboard and HTTP API. Use another free port if needed. |
| Kubo API | `http://127.0.0.1:5001` | Optional local IPFS daemon API; keep private to the computer. |
| Anvil RPC | `http://127.0.0.1:8545` | Optional local EVM chain for development/testing. |

The DCAS web port can be changed with `--port XXXX`. This does not change Kubo's API port, Anvil's RPC port, or the registry settings. Configure the relevant integration and start its service separately.

## Further reading

- [USER_GUIDE.md](./USER_GUIDE.md) — using DCAS and understanding its limits.
- [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) — deploying the registry and testing with Anvil and MetaMask.
- [DECENTRALIZED_STORAGE.md](./DECENTRALIZED_STORAGE.md) — configuring Kubo and IPFS.
- [Foundry installation documentation](https://getfoundry.sh/introduction/installation/).
- [Kubo installation documentation](https://docs.ipfs.tech/install/command-line/).
