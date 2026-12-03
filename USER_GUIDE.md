# DCAS User Guide

DCAS (Decentralized Content-Addressed Storage) helps you store files across a storage network, then find and check them later. It creates a content ID for each file and can verify whether a downloaded file still matches its recorded integrity data.

This guide explains what DCAS does, how to use its dashboard, and what its blockchain and decentralization features mean in practice.

## What DCAS can help you do

- Upload public files or text notes to the DCAS storage network.
- Browse and search public files and folders.
- Download files and check their integrity against DCAS records.
- Optionally pin an encrypted copy to IPFS through a Kubo node.
- Optionally register a public file's integrity metadata and registering wallet address on an EVM blockchain.

DCAS is useful when you want a file to have a verifiable content fingerprint and, when configured, a public record that others can check. It is not a replacement for a secure backup or an access-controlled private document service.

## How the parts fit together

```text
Browser dashboard
    │ upload, browse, download, verify
    ▼
Flask API ──────> SQLite or MongoDB metadata
    │
    ├── encrypts the file and distributes coded data to storage nodes
    ├── optionally pins an encrypted envelope to Kubo/IPFS
    └── optionally checks EVM registration

Browser wallet ── user-approved transaction ──> EVM registry contract
```

The server coordinates uploads and retrieval. The blockchain stores a reference and integrity metadata, not the file contents.

## Start DCAS

From the project directory, install dependencies if needed and run the server:

```powershell
python -m pip install -r requirements.txt
python -m dcas.run_server
```

By default, the dashboard is at `http://127.0.0.1:5000`. If that port is already in use, stop the existing DCAS server or choose another port, for example:

```powershell
python -m dcas.run_server --port 5001
```

Use the URL matching the port you started. If the operator has enabled `DCAS_APP_TOKEN`, the dashboard asks for the app invite code when it first loads and checks it before loading protected content. If the code is rejected, the dashboard clears it, explains the rejection, and prompts again until a valid code is entered or you cancel. If you cancel, select **Refresh dashboard** to try again. A valid code is kept in that browser tab's session storage and sent with protected requests, so you do not need to enter it again for each action in that tab. Browsing does not require a wallet. Regular wallet-owned public uploads require a configured blockchain registry and a connected wallet; Admin uploads use a separate path.

## Use the dashboard

### Browse, search, and download

1. Open the dashboard URL in your browser.
2. Select **Public files** to browse the library, or search by filename or CID.
3. Use a file's available actions to view, download, or verify it.
4. Use **Check file hash** to compare a local file with public DCAS records.
5. View **Network** for storage-node status and **Activity** for recent events.

Public files are intended to be visible to visitors. Do not upload sensitive data as a public file.

### Upload a file or note

1. Open **Upload a file** and choose or drop a file, or enter text under **Save a note**.
2. Keep the upload public if it should appear in the Public Library.
3. Follow the dashboard prompt:
   - For a regular wallet-owned upload, connect a wallet on the configured chain and approve the registration transaction; the server must have a blockchain registry configured; or
   - Unlock Admin Mode if your deployment permits the Admin upload path.
4. After a wallet registration is confirmed, the file appears in **Public files** with the registering wallet address in the **OWNER** column.

Wallet uploads are staged first and remain out of the public listing until the blockchain transaction is confirmed. Admin upload behavior depends on the deployment configuration. Without a configured registry, an authorized Admin may still store files, but those uploads do not get an on-chain record.

### Manage your files and folders

- Connect the wallet that registered a file to delete that file. DCAS asks the wallet to sign a one-time authorization message; this is not a blockchain transaction and does not cost gas.
- A connected wallet can create folders, add its own registered files to its folders, and remove or delete its own folders. Deleting a folder does not delete its files.
- Wallet ownership is checked by the server. A wallet cannot delete another wallet's files or folders, or add another wallet's files to its folders. Admin Mode can manage any public file or folder.
- Files without a confirmed wallet registration and older folders without a recorded wallet owner are Admin-only to delete.
- Deleting a file removes it from DCAS storage, but its public blockchain registration record cannot be removed by this action.

## What the blockchain does

When enabled, the EVM registry records a hash derived from the DCAS manifest CID, the file's content hash and Merkle root, the registering wallet address, a timestamp, and optionally an IPFS CID.

This helps you:

- Compare a file's integrity data with a public on-chain reference.
- See which wallet address registered the record, without relying only on the server's database.
- Let the uploader submit the registration transaction from their own browser wallet.

The registry does not store, encrypt, or serve the file. A wallet address is not proof of a real-world identity or legal ownership. On a public EVM chain, registration metadata and wallet activity are public and generally permanent. Wallet transactions on a real network may require gas fees.

### Try wallet registration locally

For a no-cost practice setup, use the [Local Browser Wallet Testing guide](./wallet_guide.md) together with the startup and deployment steps in [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md). Anvil uses a local simulated chain (normally Chain ID `31337`) with fake test ETH. Its default private keys are public development keys: never send real funds to them or use them on a public network. Stopping Anvil resets its contracts and registrations.

## What “decentralized” means in DCAS

DCAS has decentralized features, but a default installation is not fully decentralized:

- **Storage:** The app distributes coded data across storage nodes. A default setup may keep those nodes on the same computer; independent operators and remote node configuration are needed for distribution across machines or organizations.
- **IPFS:** Optional Kubo pinning can make an encrypted envelope available through IPFS. One local Kubo node alone does not ensure the content remains available; other peers must pin or retain it.
- **Blockchain:** An optional EVM registry provides a shared, independently verifiable record. It does not host file contents or guarantee that storage peers are online.
- **Coordination and keys:** The Flask server coordinates requests and holds the key needed to decrypt stored files. Metadata is indexed in SQLite or MongoDB, not agreed by a blockchain consensus system.

For meaningful resilience, operate independent storage/IPFS peers, protect and back up the encryption and PoR keys, and keep additional backups.

## Privacy and reliability limits

- Public uploads and their metadata are discoverable by design.
- DCAS encrypts stored envelopes, but the server needs the decryption key to serve files. Encryption does not make a public upload private from the service operator.
- IPFS CIDs and blockchain records can be publicly observable and persistent.
- A blockchain record proves that a wallet address registered data on a selected chain; it does not prove that the file is available or that the address belongs to a particular person.
- Losing the storage encryption key can make stored files unrecoverable. Keep protected backups.
- Local Anvil records disappear when the local chain is stopped. They are for testing, not permanent public registration.

## More details

- [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md) — Windows setup for Python, Kubo, Foundry/Anvil, and MetaMask.
- [ARCHITECTURE.md](./ARCHITECTURE.md) — components, technologies, workflow, and architecture limits.
- [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) — contract behavior, registration modes, and local wallet testing.
- [DECENTRALIZED_STORAGE.md](./DECENTRALIZED_STORAGE.md) — Kubo/IPFS setup and operator guidance.
- [wallet_guide.md](./wallet_guide.md) — step-by-step MetaMask setup for the local Anvil test chain.
