# DCAS Architecture

DCAS (Decentralized Content-Addressed Storage) combines a distributed storage-node network with a web dashboard, optional Kubo/IPFS pinning, and an optional EVM registry. Public files remain browseable and verifiable without a wallet. A visitor can connect an injected EVM wallet to register a public file under their own address.

## System overview

```mermaid
flowchart LR
    Browser["Browser dashboard<br/>EIP-6963 wallet"] -->|HTTP API| API["Flask API"]
    API --> Enc["AES-256-GCM envelope"]
    Enc --> PoR["Pairing PoR / XOR 2-of-3"]
    PoR --> Nodes["Storage nodes"]
    API --> Metadata["SQLite or MongoDB<br/>manifest and audit index"]
    API -->|optional loopback Kubo RPC| Kubo["Kubo daemon"]
    Kubo --> IPFS["IPFS content network"]
    Browser -->|user-signed registerFile| EVM["EVM registry contract"]
    API -->|verify receipt, event and record| EVM
```

The server coordinates uploads, manifests, access control, and retrieval. The storage nodes distribute coded shards; Kubo is an optional additional store for encrypted envelopes; the EVM contract is an optional public registry. These are complementary parts, not a claim that every service or piece of metadata is decentralized.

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
| Desktop launch | PyWebView and a loopback proxy | Provide a desktop shell around the local web application |

## Public file upload

1. The browser sends the file and its registration mode to the Flask API.
2. The API derives the DCAS content ID from the original content, encrypts the stored envelope with AES-256-GCM, and creates a PoR manifest.
3. The storage network stores the coded ciphertext shards. If `DCAS_IPFS_API_URL` is configured, the API also pins the encrypted envelope to the local Kubo node and records the resulting raw IPFS CID in the manifest.
4. With a connected wallet, the API stages the manifest and returns the DCAS CID, optional IPFS CID, contract address, ABI fragment, encoded call data, and chain ID. It does not sign or broadcast a transaction on the visitor's behalf.
5. The browser asks the wallet to call `registerFile`. After a successful receipt, the browser submits the transaction hash to the API. The API validates the receipt, matching event, transaction sender, and current on-chain record before updating the local manifest and owner column.
6. With an unlocked Admin session, the server can instead submit the registration using its configured signing key. This optional Admin-relayed path does not replace user-signed registration.

Files staged for a wallet are not listed in the Public Library until their registration is confirmed. Shared/private data is not published to IPFS or registered on-chain by these upload flows.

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
- Set `DCAS_BLOCKCHAIN_RPC_URL`, `DCAS_BLOCKCHAIN_CHAIN_ID`, and `DCAS_BLOCKCHAIN_CONTRACT_ADDRESS` to enable registry verification and user-signed registration.
- Set `DCAS_BLOCKCHAIN_PRIVATE_KEY` only when enabling the optional server-signed Admin fallback. Keep it outside source control and restrict access to it.

For local browser-wallet testing, Anvil can provide an EVM RPC at `http://127.0.0.1:8545` with chain ID `31337`. Its test ETH has no real-world value, and stopping Anvil resets the local chain, including deployed contracts and registrations. Never use Anvil's publicly known test keys with real funds or on a public network. See [BLOCKCHAIN_REGISTRY.md](./BLOCKCHAIN_REGISTRY.md) for the setup steps.

Storage encryption and PoR keys must be backed up securely. Losing the storage encryption key makes stored ciphertext unavailable; losing PoR key material can prevent storage operations. Keep backups encrypted and separate from the server.

## Decentralization limits

The blockchain record and IPFS content addressing can be independently verified, and storage can be distributed across operators. The Flask server still coordinates requests and holds the decryption key; its metadata database is an index rather than a consensus system. A deployment is only as distributed and resilient as its independently operated storage peers, Kubo peers, network connectivity, and backups.
