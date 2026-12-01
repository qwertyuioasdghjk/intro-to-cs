# DCAS Architecture and Workflow

## What this project is

DCAS is a Python content-addressed file-storage application with a web dashboard,
REST API, local storage-node simulation, metadata database, and integrity audit
tools. Files are identified by their SHA-256 content hash and stored as
encrypted, erasure-coded shards.

Despite the workspace's `Project-blockchain` directory name, the inspected
application does not implement a blockchain: there is no chain, consensus
protocol, smart-contract runtime, or blockchain client library in its
application dependencies. Its "network" is primarily a set of storage-node
directories managed by the application.

## Architecture at a glance

```text
 Browser
   |  dashboard (HTML/CSS/JavaScript) and JSON/HTTP API
   v
 Flask application (dcas/api/server.py)
   |-- Upload, download, file/folder, status, and verification routes
   |-- Access controls, request limits, quotas, and audit events
   |
   +--> StorageNetwork (dcas/storage/network.py)
   |      |-- StorageNode objects and node directories
   |      |-- AES-GCM encrypted content
   |      |-- 2-of-3 XOR erasure-coded shards
   |      |-- Per-shard hashes, Merkle proofs, and PoR tags
   |      +-- Optional authenticated node HTTP service for reads/challenges
   |
   +--> IntegrityVerifier (dcas/verifier/verifier.py)
   |      +-- Full-file, chunk, Merkle, retrievability, and PoR checks
   |
   +--> MetadataStoreProtocol
          |-- SQLite by default (built-in sqlite3)
          +-- MongoDB when DCAS_MONGODB_URI is configured
             Manifests, file/folder metadata, and audit log

 Optional desktop client
   Desktop window/browser -> loopback proxy -> Flask API
                            (adds the app invite header)
```

### Main components

| Component | Responsibility |
|---|---|
| `dcas/api/server.py` | Flask dashboard/API, app initialization, request handling, access controls, and audit logging. |
| `dcas/core/` | File chunking, SHA-256 hashing, content identifiers (CIDs), and Merkle trees/proofs. |
| `dcas/storage/network.py` | Places and retrieves shards, coordinates local nodes, and builds file manifests. |
| `dcas/storage/node.py` | Stores shard bytes and associated proof/tag data in a node's directory. |
| `dcas/storage/encryption.py` | AES-256-GCM storage envelope and keyed content fingerprinting. |
| `dcas/storage/erasure.py` | Educational 2-data-shard + 1-XOR-parity (2-of-3) encoding and reconstruction. |
| `dcas/storage/por.py` | Pairing-based proof-of-retrievability tag generation and proof operations. |
| `dcas/verifier/verifier.py` | Runs integrity, membership, retrievability, PoR, and network audit checks. |
| `dcas/database/` | SQLite and MongoDB implementations behind a shared metadata-store protocol. |
| `dcas/storage/node_server.py` | Optional authenticated HTTP sidecar for node chunk reads and challenge responses. |
| `dcas/desktop_client.py` | Optional client setup/window and loopback proxy for attaching the invite header. |

The regular API's PoR mode requires at least three nodes. It stores one distinct
shard on each of three nodes; the configured replication option is a legacy
setting and does not increase this PoR placement count. The current network
implementation uses local node directories for storage. Configuring node
service URLs does not make uploads or shard placement remote; the sidecar is
used for selected read and challenge requests.

## Workflows

### Upload

1. A browser or client submits a file to `POST /api/upload` (or text to
   `POST /api/upload/text`). The API applies configured access checks, request
   size limits, quotas, and rate limits.
2. DCAS hashes the original file and generates its content identifier (CID).
   The manifest retains this original-content identity.
3. The storage encryptor wraps the file with AES-256-GCM. This is storage-layer
   encryption: the API receives plaintext and has access to the encryption key.
4. The encrypted bytes are encoded into two data shards and one XOR parity
   shard. Each shard is assigned to a distinct node.
5. DCAS calculates shard hashes and Merkle proofs, and creates pairing-based
   PoR tags bound to the file, node, shard, and sector.
6. Shards and their proof/tag data are saved by the storage nodes. A manifest
   containing the CID, placements, sizes, Merkle root, erasure-code parameters,
   and PoR information is saved in SQLite or MongoDB. An audit event records
   the upload.

### Download / recovery

1. The API looks up the file manifest by CID.
2. The storage network fetches candidate shards and checks each against its
   committed chunk hash.
3. Any two valid shards reconstruct the encrypted content; one unavailable or
   hash-detectably corrupted shard can therefore be tolerated.
4. The API authenticates and decrypts the AES-GCM envelope, records the
   retrieval event, and returns the original file.

### Verification

- **Full-file integrity:** retrieve and reconstruct the file, decrypt when
  applicable, and compare its content hash with the CID.
- **Chunk / Merkle verification:** validate shard hashes or a Merkle proof
  against the manifest's committed root.
- **PoR challenge:** sample sectors on a node and verify the aggregate
  pairing-based proof without returning the sector data.
- **Audit:** check availability and integrity across stored placements; results
  and verification events are exposed through the API and audit log.

PoR audits are probabilistic checks, not guarantees that every corrupted sector
will be detected in each audit. The PoR documentation describes the scheme as
an educational prototype and cautions against production use for valuable or
adversarial data.

## Technologies and libraries

### Runtime dependencies (`requirements.txt`)

| Technology / library | Use |
|---|---|
| Python | Application and storage implementation. |
| Flask 3.x | Web dashboard, REST endpoints, and request handling. |
| Waitress 3.x | Production WSGI server; the launcher defaults to loopback binding. |
| PyMongo 4.x | Optional MongoDB backend for metadata/audit storage. |
| `cryptography` | AES-GCM storage encryption and RSA-based PDP-related operations. |
| `py-ecc` | BLS12-381 / pairing operations for the educational PoR implementation. |
| `py_arkworks_bls12381` (Python 3.11+) | Optional native acceleration for PoR tag generation. |
| Rich | Terminal output in the demo program. |

### Standard library and optional tooling

- Python standard library: `sqlite3` (default metadata backend), `hashlib`,
  `json`, `http.server`, `urllib`, `concurrent.futures`, `threading`, and
  filesystem/process utilities.
- Frontend: server-rendered HTML with plain CSS and JavaScript; no frontend
  framework or charting library was found in the dashboard assets.
- Desktop client: Tkinter setup dialog and browser integration; `pywebview` is
  used when installed, otherwise browser fallbacks are used. These are optional
  and are not listed in `requirements.txt`.
- Windows executable packaging: PyInstaller is invoked by the build script but
  is not a runtime requirement listed in `requirements.txt`.
- Tests use Python's `unittest` framework.

## Entry points and data locations

- Start the API: `python -m dcas.run_server`
- Start a node sidecar: `python -m dcas.storage.node_server`
- Demo: `python -m dcas.demo`
- Default API storage directory: `./dcas_api_network`
- Default API metadata database: `dcas_api_metadata.db`
- Set `DCAS_MONGODB_URI` to select MongoDB instead of SQLite.

The desktop client stores its connection configuration under the user's
`~/.dcas/client_config.json`. Storage and PoR keys are generated/configured
separately; protect and back them up securely because stored data depends on
them for decryption and future PoR operations.

## Source references

- API startup and server selection: `dcas/run_server.py`
- Component wiring and HTTP routes: `dcas/api/server.py`
- Shard placement/retrieval: `dcas/storage/network.py`
- Local node storage: `dcas/storage/node.py`
- Integrity checks: `dcas/verifier/verifier.py`
- Dependencies: `requirements.txt`
- PoR design and limitations: `dcas/STORAGE_PDP.md`
- Storage encryption notes: `dcas/STORAGE_ENCRYPTION.md`
