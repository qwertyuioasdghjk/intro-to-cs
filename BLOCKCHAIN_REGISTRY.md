# DCAS Blockchain Registry

DCAS can anchor public-file ownership and integrity metadata to an EVM contract. The registry complements the storage network: it records a public reference to a DCAS manifest but does not store file contents.

## Contract behavior

`contracts/DCASRegistry.sol` exposes `registerFile`, `getFileRecord`, and `getFileRecordById`.

- Any EVM account may register a previously unseen file ID.
- The file ID is `keccak256` of the **DCAS manifest CID string**. It is not the raw IPFS CID.
- The first registering address becomes the owner. The contract stores the content hash, Merkle root, owner, registration timestamp, and metadata/IPFS CID.
- A different address cannot overwrite the record. The original owner may register the same file ID again to update its record.
- `FileRegistered` emits the file ID, content hash, recorded Merkle root, registering owner, timestamp, and metadata CID.
- The deployment address is retained as `registrar` for reference; it is not an authorization gate.

The optional metadata CID is the raw IPFS CID of the encrypted envelope. It is empty when IPFS pinning is not enabled. The content hash and Merkle root are `bytes32` values from the DCAS manifest.

## Registration modes

### User-signed browser wallet

1. The visitor connects an injected EVM wallet through EIP-6963 discovery. No hosted wallet-provider account or server Admin unlock is required.
2. The browser posts a public file to `POST /api/upload` with `registration_mode=wallet` and the connected `wallet_address`. The backend encrypts and stores the file, optionally pins the encrypted envelope to Kubo, and stages the manifest.
3. The API responds with `dcas_cid`, optional `ipfs_cid`, `chain_id`, `contract_address`, the `registerFile` ABI fragment, encoded arguments, and transaction calldata. The backend does not sign or broadcast this transaction.
4. The visitor's wallet signs and sends `registerFile`.
5. Once the transaction is mined, the browser posts `{"dcas_cid":"...","tx_hash":"0x..."}` to `POST /api/blockchain/confirm`.
6. The backend verifies the receipt status, destination contract and chain, unique matching `FileRegistered` event, transaction sender, and current registry record. It records the verified owner and transaction hash in the local manifest. Pending uploads stay out of `GET /api/files`; confirmed files appear with the wallet address as owner.

If the transaction is not mined yet, confirmation returns `202` with a pending status. Invalid or mismatched transactions are not recorded as successful registrations.

### Admin-relayed fallback

When an Admin session is unlocked and `DCAS_BLOCKCHAIN_PRIVATE_KEY` is configured, `POST /api/upload` can use its default `admin` registration mode and the server submits the transaction. Existing Admin authorization and one-step upload behavior are retained. The server validates the mined record before storing transaction metadata.

Admin retry/registration endpoint: `POST /api/blockchain/register/<dcas_cid>`. It requires an authorized Admin session and a configured server signer.

## CID parameters

The `<cid>` path parameter in these routes is always the **DCAS manifest CID**:

- `POST /api/verify/<cid>/blockchain`
- `POST /api/verify/<cid>/ipfs`
- `GET /api/download/<cid>`
- `POST /api/ipfs/pin/<cid>`
- `POST /api/blockchain/register/<cid>`

The API looks up the manifest using this DCAS CID. If that manifest has an `ipfs.cid` field, the backend uses that value as the raw IPFS CID for Kubo retrieval, pinning, or registry metadata. Do not pass the raw IPFS CID as `<cid>` to these routes.

## Configuration and deployment

Install the Python dependencies from `requirements.txt`, install Foundry for contract testing, and set:

```text
DCAS_BLOCKCHAIN_RPC_URL=https://your-trusted-evm-rpc
DCAS_BLOCKCHAIN_CHAIN_ID=...
DCAS_BLOCKCHAIN_CONTRACT_ADDRESS=...
```

For a local development chain, loopback HTTP RPC is accepted. Remote RPC URLs must use HTTPS. The server signing key is optional and is only needed for the Admin-relayed mode:

```text
DCAS_BLOCKCHAIN_PRIVATE_KEY=...
```

Never commit a real private key, place it in a public log, or expose it to browser code. Wallet-signed transactions are created by the connected browser wallet; the server only needs RPC access to verify them.

Deploy from the project root using `python contracts/deploy.py` after setting the RPC URL, chain ID, and deployment private key in the process environment. The helper prints the resulting contract address; set that address as `DCAS_BLOCKCHAIN_CONTRACT_ADDRESS` for the API.

Check `GET /api/blockchain/status` to see whether the registry is configured, the target chain and contract, and whether an Admin signer is available. The status endpoint does not expose the private key.

## Local Browser Wallet Testing (Anvil + MetaMask)

This walkthrough uses Anvil, Foundry's local development blockchain, and MetaMask's normal browser extension. It does not need a hosted wallet account, an external RPC provider, or real cryptocurrency. Run the browser, Anvil, and DCAS on the same computer because the RPC address below is loopback-only.

Anvil runs a simulated chain at `http://127.0.0.1:8545` with Chain ID `31337`. By default, its generated accounts each start with 10,000 fake test ETH. This ETH exists only inside the local simulation, costs nothing, and has zero real-world value. Anvil's default test keys are public and widely known: **never send real funds to them or import them into a wallet you use on a public network.**

### 1. Start Anvil

Open PowerShell in the project directory and start the local chain. Keep this terminal open:

```powershell
anvil --host 127.0.0.1 --port 8545 --chain-id 31337
```

Anvil prints its test account addresses and private keys in the terminal output. The default Account #0 is:

```text
Address:     0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
Private key: 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
```

This is a public, disposable development key, not a secret. Use it only with the local Anvil chain.

### 2. Deploy the registry contract

Open a second PowerShell window in the project directory and deploy the contract using the local Account #0:

```powershell
forge create contracts/DCASRegistry.sol:DCASRegistry --broadcast --rpc-url http://127.0.0.1:8545 --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
```

The command prints the deployed contract address. With a fresh default Anvil chain and this first deployment, it should be `0x5FbDB2315678afecb367f032d93F642f64180aa3`. Use the address printed by your deployment if it differs.

### 3. Start DCAS with the local registry

In another PowerShell window, set the local chain and contract configuration, then start the app on port 5001:

```powershell
$env:DCAS_BLOCKCHAIN_RPC_URL = "http://127.0.0.1:8545"
$env:DCAS_BLOCKCHAIN_CHAIN_ID = "31337"
$env:DCAS_BLOCKCHAIN_CONTRACT_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
python -m dcas.run_server --port 5001
```

`--port` selects the DCAS dashboard and API port, not the blockchain RPC port. You can replace `5001` with any available port, for example `--port 5002`, if 5001 is already in use. Open the dashboard at `http://127.0.0.1:<port>` and check registry status at `http://127.0.0.1:<port>/api/blockchain/status`, replacing `<port>` with the number you chose. Keep the RPC URL set to `http://127.0.0.1:8545`; changing the DCAS port does not start Anvil or configure a registry. The environment variables above must be set in the same PowerShell window where you start DCAS.

If your deployment printed a different contract address, use that value instead. If `DCAS_APP_TOKEN` is configured, the dashboard may still request an app invite for invite-protected features; wallet status, staging, and confirmation use the public wallet flow.

### 4. Add Anvil to MetaMask

In MetaMask, open **Settings → Networks → Add network → Add a network manually**, then enter:

| Setting | Value |
| --- | --- |
| Network name | DCAS Local Anvil |
| RPC URL | `http://127.0.0.1:8545` |
| Chain ID | `31337` |
| Currency symbol | `ETH` |

Save the network and switch MetaMask to it. Then use **Account menu → Add account or hardware wallet → Import account**, and paste the Anvil Account #0 private key shown above. Confirm the imported address matches `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`. The account's test ETH is available only on this local chain.

### 5. Connect and register a test file

1. Open `http://127.0.0.1:5001` in the same browser where MetaMask is installed.
2. Click **Connect Wallet** and choose the imported Anvil account. Confirm the dashboard shows chain `31337` and the registry as available.
3. In **Upload a file**, select a non-sensitive test file and keep it public.
4. Submit the upload. Review the MetaMask transaction and approve it. The transaction uses only the local test chain and fake test ETH.
5. After confirmation, check **Public files**. The account address should appear in the file's **OWNER** column. The registry status should identify the deployed contract address.

### Cleanup and reset

Stop the DCAS and Anvil processes with `Ctrl+C` in their respective terminals. Stopping Anvil resets this temporary chain, including the deployed contract, test balances, and registrations; start it and deploy the contract again before another test. In MetaMask, remove **DCAS Local Anvil** from **Settings → Networks** and remove the imported test account from the account menu when finished. You do not need to uninstall MetaMask; if you installed the extension only for this test and want to remove it, do so through your browser's extension manager.

## Verification and limits

`POST /api/verify/<dcas_cid>/blockchain` compares the manifest's file ID, content hash, and Merkle root with the contract record. A registry entry is an integrity/ownership anchor, not proof that the storage peers are currently online or that a user has exclusive access to plaintext.

Private/shared file contents are not placed on-chain. Public registry metadata is visible on the selected EVM network. Remember that wallet transactions and IPFS CIDs may be publicly observable and persistent.

Contract tests are in `contracts/test/DCASRegistry.t.sol`; Python registry and API flow tests are in `dcas/tests/`.
