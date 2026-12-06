# DCAS Architecture

DCAS (Decentralized Content-Addressed Storage) combines a distributed storage-node network with a web dashboard, optional Kubo/IPFS pinning, and an EVM registry for wallet-owned uploads. The registry is not required for browsing or the Admin upload path. Public files remain browseable and verifiable without a wallet. A visitor can connect an injected EVM wallet to register a public file under their own address.

## System overview

```mermaid
flowchart LR
    Browser["Browser dashboard"] -->|HTTP / JSON API| API["Flask API"]
    Desktop["DCAS.exe<br/>desktop shell + loopback proxy"] -->|HTTP / JSON via local proxy<br/>adds app invite header| API
    Wallet["Injected browser wallet<br/>EIP-6963 / EIP-1193"] -->|user-approved transaction| EVM["EVM registry contract"]
    API --> Enc["AES-256-GCM envelope"]
    Enc --> PoR["Pairing PoR / XOR 2-of-3"]
    PoR --> Nodes["Storage nodes"]
    API --> Metadata["SQLite or MongoDB<br/>manifest and audit index"]
    API -->|optional loopback Kubo RPC| Kubo["Kubo daemon"]
    Kubo --> IPFS["IPFS content network"]
    API -->|verify receipt, event and record| EVM
```

The browser dashboard and `DCAS.exe` are two ways to access the Flask API. `DCAS.exe` opens the dashboard and forwards its HTTP/JSON requests through a local loopback proxy, which adds the app invite header before forwarding them to the configured server. For wallet-owned uploads, a browser wallet that exposes an injected EIP-6963/EIP-1193 provider submits the user-approved transaction directly to the EVM registry; the API then verifies the transaction. Wallet support in a desktop client depends on whether its browser runtime exposes an injected wallet provider. The storage nodes distribute coded shards; Kubo is an optional additional store for encrypted envelopes; the EVM contract is a public registry used by wallet-owned uploads. These are complementary parts, not a claim that every service or piece of metadata is decentralized.

## IPFS and blockchain in plain language

They solve different problems:

| Technology | What it does in DCAS | What it does not do |
| --- | --- | --- |
| **IPFS (through Kubo)** | Can keep an extra, content-addressed copy of the DCAS encrypted storage envelope. DCAS records the IPFS CID and may retrieve this copy as a fallback if its storage nodes cannot serve the file. | Does not record the uploader's wallet or prove who registered a file. IPFS is optional; the ordinary DCAS storage-node network works without Kubo. |
| **Blockchain (EVM registry)** | Records public registration metadata, including a reference to the DCAS manifest, integrity hashes, registration time, and the registering wallet address. DCAS can compare a file's integrity details with this record. Regular wallet-owned public uploads require this registry and a wallet transaction confirmed on the configured chain. | Does not store, encrypt, or serve the file. A wallet address is not proof of a real-world identity, and a registry entry does not guarantee that file data remains available. |

In short: **DCAS storage and optional IPFS hold encrypted file data; the blockchain holds a public receipt about the file.** The blockchain is not needed just to browse public files or use the separate Admin upload path. Anvil is a local development blockchain for testing this registration flow; a deployment can instead use another configured EVM network. Kubo/IPFS remains optional.

## Components and technologies

| Component | Technologies | Responsibility |
| --- | --- | --- |
| Dashboard | HTML, CSS, vanilla JavaScript, Flask/Jinja templates | Browse, search, download, verify, upload, connect injected wallets |
| Wallet connection | EIP-6963 provider discovery, EIP-1193 `window.ethereum` requests | Discover browser wallets, request account/network access, send user-approved transactions; no frontend wagmi, viem, or web3.js dependency |
| API and server | Python, Flask, Waitress | Public REST API, upload orchestration, access and Admin authorization |
| Content identity | SHA-256 via Python `hashlib`, content-addressed IDs, Merkle trees | Identify content and verify file/chunk integrity |
| Storage | Python storage nodes, custom XOR 2-of-3 pairing PoR, `cryptography` (`AESGCM`), `py-ecc`; optional `py_arkworks_bls12381` accelerator | Encrypt and distribute coded storage data, then retrieve and authenticate it |
| Metadata | Python `sqlite3` by default; optional MongoDB via `pymongo` | Store file manifests, owner labels, IPFS/registry pointers, and audit events |
| Optional IPFS | Kubo HTTP RPC, `requests` | Pin and retrieve encrypted storage envelopes |
| Optional blockchain | Solidity 0.8.24, Web3.py (`web3`), `py-solc-x` (`solcx`) for deployment | Record file owner, content hash, Merkle root, timestamp, and optional IPFS metadata CID |
| Demo CLI | `rich` | Format demo output and tables |
| Desktop client | PyWebView or a system browser, loopback HTTP proxy | Display the dashboard and forward API requests to the configured server with the app invite header |

## Why these technologies?

| Technology | Why it is used | Trade-off or limit |
| --- | --- | --- |
| HTML, CSS, vanilla JavaScript, and Flask/Jinja | Use browser-native UI technologies and render the dashboard from the Python server without requiring a separate frontend build system. | The frontend has fewer framework abstractions, so UI behavior and state are managed directly in JavaScript. |
| EIP-6963 and EIP-1193 | Provide standard ways to discover injected browser wallets and request accounts, network information, and user-approved transactions without tying the app to one wallet vendor. | A wallet-owned upload needs a compatible injected wallet and the correct network; the user must approve the chain transaction. |
| Python, Flask, and Waitress | Keep the API, upload pipeline, storage orchestration, and verification in the project's Python stack. Flask handles HTTP routes; Waitress serves the app as a production WSGI server. | The API remains a central service that coordinates requests and must be available to clients. |
| `hashlib`, SHA-256 content IDs, and Merkle trees | Identify exact file bytes and efficiently verify chunks or shards against a compact root. See the [storage-mechanism rationale](#sha-256-content-ids-and-chunk-hashes) for details. | Hashes detect mismatches but do not prevent modification; verification depends on a trusted expected digest or root. |
| `cryptography` AES-256-GCM | Encrypt the storage envelope before it is split and sent to storage nodes; authenticated encryption detects changes to ciphertext during decryption. | The API handles plaintext uploads and keeps the decryption key, so this is not end-to-end encryption from the server operator. |
| XOR 2-of-3 coding and pairing PoR (`py-ecc`, optional `py_arkworks_bls12381`) | Erasure coding provides recovery from one missing shard; PoR audits sampled stored sectors without downloading a whole shard. `py-ecc` provides the Python cryptographic implementation, while the optional native backend accelerates tag generation. | The PoR design is an educational prototype with probabilistic audits and documented limitations; the native accelerator is an optimization, not a security upgrade. See [Why these storage mechanisms?](#why-these-storage-mechanisms). |
| SQLite, optional MongoDB, and `pymongo` | SQLite provides a local, serverless metadata database by default. MongoDB is available when an operator wants to use a separate metadata service through the same metadata-store interface. | SQLite metadata is local to the host; MongoDB adds a separately operated service and its own availability and security requirements. |
| Kubo HTTP RPC, IPFS, and `requests` | Kubo lets DCAS pin and retrieve an additional content-addressed copy of the encrypted envelope; `requests` sends the HTTP RPC calls. | This is optional and requires a reachable local Kubo daemon. IPFS pinning does not replace the DCAS manifest or guarantee that peers remain available. |
| Solidity, Web3.py, and `py-solc-x` | Solidity defines the EVM registry; Web3.py reads and verifies contract data; `py-solc-x` supports compiling Solidity contracts from Python deployment tooling. | Registry data is public on the selected chain, transactions may cost gas, and blockchain registration does not store or serve file contents. |
| `rich` | Makes the educational command-line demo's status and tables easier to read. | It improves CLI presentation only; the web API does not depend on it for storage or verification. |
| PyWebView, system browser, and loopback HTTP proxy | Package the dashboard as a Windows desktop client while reusing the existing web UI and forwarding requests to the selected server with the app invite header. | Wallet access depends on whether the chosen webview or browser exposes an injected wallet provider. |

## Why these storage mechanisms?

Each mechanism addresses a different storage concern. Together they help DCAS recover from a single shard loss, detect unexpected changes, verify individual pieces, and audit storage without repeatedly downloading whole files.

### 2-of-3 XOR erasure coding

DCAS's PoR storage layout makes two data shards and one XOR parity shard, placing the three shards on separate nodes. Any two distinct shards can reconstruct the encrypted file, so a single unavailable or corrupt shard does not necessarily make the file unrecoverable. Since each shard is roughly half the original data size, the total shard storage is approximately **1.5× the data size**, plus padding and metadata. This uses less space than three full replicas while tolerating one shard failure; it cannot recover if two shards are lost.

### SHA-256 content IDs and chunk hashes

A filename or URL identifies a location or label, not the bytes themselves. DCAS uses SHA-256 content IDs and hashes of stored chunks or shards so retrieved data can be checked against the expected digest. If bytes change due to corruption or tampering, the digest comparison fails. Hashes detect unexpected changes; they do not prevent someone from changing data, and the expected digest must itself come from a trusted manifest or commitment.

### Merkle trees

A Merkle tree combines the hashes of chunks or shards into a single root hash. DCAS can give a verifier a Merkle proof for an individual piece, so the verifier checks its membership against the root without downloading or hashing the entire file. The registry stores the compact SHA-256 Merkle root rather than every piece hash, avoiding a large on-chain list. The individual proof is checked off-chain against that root; the root alone does not prove that the file is currently available.

### BLS12-381 Proof of Retrievability

Downloading a whole shard just to audit it can use substantial bandwidth. DCAS can instead challenge a storage node on randomly selected sectors and verify its aggregate pairing-based PoR response without receiving those sectors or the entire shard. This gives a probabilistic check that the node retains the challenged data; it does not guarantee every audit detects every missing or corrupted sector. The current pairing-PoR implementation is an educational prototype, not a production-audited storage protocol, and has documented limitations including possible collusion between nodes.

### Client access and wallet transactions

The project uses both a regular browser dashboard and `DCAS.exe`:

- The **browser dashboard** sends HTTP/JSON requests to the Flask API. For wallet-owned uploads, its JavaScript discovers injected wallets with EIP-6963 and uses the EIP-1193 provider to request the account and ask the wallet to submit the registry transaction.
- **`DCAS.exe`** is a desktop shell around the dashboard, not a separate blockchain client. It forwards the dashboard's HTTP requests through a local loopback proxy, which adds the app invite header before forwarding them to the configured DCAS server.
- The **wallet provider sends and signs the transaction**; neither `DCAS.exe` nor the Flask API signs on behalf of a regular user. The API verifies the resulting transaction and registry record. Wallet uploads through `DCAS.exe` work only if its selected webview or browser exposes an injected wallet provider; otherwise, use a regular browser with a supported wallet extension.

## Admin Mode

Admin Mode is a privileged server-authorized session, unlocked with the configured `DCAS_ADMIN_TOKEN`. The API validates the token; the browser's Admin Mode indicator is not itself the security boundary. The app invite code (`DCAS_APP_TOKEN`), if enabled, is a separate access requirement and does not grant Admin privileges.

An authorized Admin can manage public-library files and folders regardless of wallet ownership, and can use the Admin upload path. Admin uploads are **public files**, not private uploads, and remain subject to the configured per-file size, storage quota, and storage-node availability limits.

The Admin upload path depends on the blockchain configuration:

- If no registry is configured, DCAS stores the upload without an on-chain registration. The OWNER column shows the optional owner label from the upload form, defaulting to `system`.
- If a registry is configured, the server needs `DCAS_BLOCKCHAIN_PRIVATE_KEY` to relay and pay for the registration transaction. The on-chain owner and OWNER column then show that signing account's address, not the Admin username.
- If a compatible wallet is connected on the configured chain, the dashboard chooses the wallet-signed upload path; that wallet must approve the registration transaction.

Keep the Admin token and any server signing key private. Admin Mode is an application permission, not an EVM contract role or proof of a user's real-world identity.

## Public file upload

1. The browser sends the file and its registration mode to the Flask API.
2. The API derives the DCAS content ID from the original content, encrypts the stored envelope with AES-256-GCM, and creates a PoR manifest.
3. The storage network stores the coded ciphertext shards. If `DCAS_IPFS_API_URL` is configured, the API also pins the encrypted envelope to the local Kubo node and records the resulting raw IPFS CID in the manifest.
4. With a connected wallet, the API stages the manifest and returns the DCAS CID, optional IPFS CID, contract address, ABI fragment, encoded call data, and chain ID. It does not sign or broadcast a transaction on the visitor's behalf.
5. For a regular wallet-owned upload, the browser asks the wallet to call `registerFile`. After a successful receipt, the browser submits the transaction hash to the API. The API validates the receipt, matching event, transaction sender, and current on-chain record before updating the local manifest and owner column. The file remains out of Public Files until this registration is confirmed.
6. With an unlocked Admin session, the server can instead submit the registration using its configured signing key. This optional Admin-relayed path does not replace user-signed registration.

Files staged for a wallet are not listed in the Public Library until their registration is confirmed. Shared/private data is not published to IPFS or registered on-chain by these upload flows.

### What appears in the OWNER column?

- **Wallet-signed registration:** after confirmation, the OWNER value is the connected wallet address that submitted the transaction.
- **Admin-signed registry registration:** when the registry is enabled and no connected wallet is being used for the upload, the OWNER value is the server signer address from `DCAS_BLOCKCHAIN_PRIVATE_KEY`, not the Admin username.
- **Admin upload without a registry:** there is no on-chain owner record. The OWNER column displays the optional label entered in the upload form, defaulting to `system`.

The form's owner label is not used as proof of blockchain ownership. When a wallet or server signer registers the file, the verified transaction sender is recorded as its owner.

## What the blockchain provides

The registry stores a hash derived from the DCAS manifest CID, the file's content hash and Merkle root, the registering wallet address, a timestamp, and an optional IPFS CID. This gives users a public reference they can compare with DCAS data to check whether the registered integrity details still match, and lets them verify which wallet registered the record without relying only on the server's database.

The registry does not store the file, keep it available, encrypt it, or identify the real-world person behind a wallet address. A registration proves that an address recorded the entry on the selected chain; it is not legal proof of ownership. Local development chains such as Anvil are temporary and their records disappear when the chain is stopped.

## Reading and verification

- Public listing, search, download, and file-integrity routes do not require a wallet.
- DCAS verification checks manifest-derived content and distributed storage integrity.
- Optional IPFS verification retrieves the encrypted envelope through Kubo, decrypts it on the server, and compares the content-addressed ID with the DCAS manifest.
- Optional blockchain verification compares the manifest's DCAS CID hash, content hash, and Merkle root with the EVM registry record.
- A download can fall back to the recorded IPFS copy if the storage-node network cannot retrieve the file.

For the API CID distinction, Kubo operations, and operator configuration, see [DECENTRALIZED_STORAGE.md](./DECENTRALIZED_STORAGE.md). For contract deployment and wallet/Admin registration, see [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md).

## Configuration and operations

Run the API from the project directory with `python -m dcas.run_server`. The production default is Waitress on `127.0.0.1:5000`; public binding requires an explicit operator choice. `DCAS_MONGODB_URI` selects MongoDB metadata; otherwise the configured SQLite database is used.

Optional integrations:

- Set `DCAS_IPFS_API_URL=http://127.0.0.1:5001` to enable local Kubo pinning and retrieval.
- Set `DCAS_BLOCKCHAIN_RPC_URL`, `DCAS_BLOCKCHAIN_CHAIN_ID`, and `DCAS_BLOCKCHAIN_CONTRACT_ADDRESS` to enable registry verification and regular wallet-owned uploads. These settings are not required for browsing or the Admin upload path.
- Set `DCAS_BLOCKCHAIN_PRIVATE_KEY` only when enabling the optional server-signed Admin fallback. Keep it outside source control and restrict access to it.

For local browser-wallet testing, Anvil can provide an EVM RPC at `http://127.0.0.1:8545` with chain ID `31337`. Its test ETH has no real-world value, and stopping Anvil resets the local chain, including deployed contracts and registrations. Never use Anvil's publicly known test keys with real funds or on a public network. See [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) for the setup steps.

### Automate local registry setup (Windows)

From PowerShell, run the setup script in the project folder. Preview its configuration first, then run it to apply the setup:

```powershell
$projectPath = Read-Host "Enter the full path to your DCAS project folder"
Set-Location -LiteralPath $projectPath
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-dcas.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-dcas.ps1
```

The script starts local Anvil if needed, deploys a new registry contract, updates blockchain and IPFS settings in `.env` while preserving unrelated entries, and launches the DCAS host and Cloudflare Tunnel when enabled in `dcas-setup.json`. A real run always deploys a new contract; stopping Anvil resets its temporary chain and registrations. The script requires Foundry, and `cloudflared` when host launch is enabled. Keep the default Anvil key restricted to local testing. For detailed steps and wallet setup, see [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md#automate-local-registry-setup-windows).

Storage encryption and PoR keys must be backed up securely. Losing the storage encryption key makes stored ciphertext unavailable; losing PoR key material can prevent storage operations. Keep backups encrypted and separate from the server.

## Decentralization limits

The blockchain record and IPFS content addressing can be independently verified, and storage can be distributed across operators. The Flask server still coordinates requests and holds the decryption key; its metadata database is an index rather than a consensus system. A deployment is only as distributed and resilient as its independently operated storage peers, Kubo peers, network connectivity, and backups.
