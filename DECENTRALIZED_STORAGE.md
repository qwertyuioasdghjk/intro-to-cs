# Decentralized Storage and Kubo

DCAS can optionally pin its encrypted storage envelope to an operator-managed Kubo node. The ordinary DCAS storage-node network remains available without Kubo. Kubo is an additional content-addressed copy, not a replacement for the DCAS manifest, encryption key, or distributed storage layout.

## Install and start Kubo on Windows

Use a current Kubo release. **Kubo v0.43.x is the recommended baseline for this guide**; avoid older releases with deprecated RPC or networking defaults. Keep the executable on the operator's PATH and verify the installed version:

```powershell
ipfs version
```

Initialize a repository once, then start the daemon:

```powershell
ipfs init
ipfs daemon
```

The local API should be available at `http://127.0.0.1:5001`. Configure DCAS to use that loopback-only RPC endpoint:

```text
DCAS_IPFS_API_URL=http://127.0.0.1:5001
```

Restart the DCAS host after changing environment configuration. Check Kubo with `ipfs id` and DCAS with `GET /api/ipfs/status`. Do not expose the Kubo RPC API to the public internet; DCAS deliberately accepts only a loopback HTTP API URL.

## Datastore capacity

Kubo's default datastore soft limit, `Datastore.StorageMax`, is 10 GB. Operators pinning larger encrypted datasets should raise it before pinning, for example:

```powershell
ipfs config Datastore.StorageMax 100GB
```

Ensure the volume has enough free space and monitor it independently. Raising the soft limit does not provision disk capacity and does not guarantee a pin can succeed if the filesystem is full.

## Operate multiple peers

Kubo peers can discover one another through the public DHT. For a multi-operator deployment, trusted operators connected over a private VPN or using known static IPs can add each other's full peer multiaddresses to `Peering.Peers` in `%USERPROFILE%\.ipfs\config` (equivalent to `~/.ipfs/config`).

Use Kubo's JSON config command, merging the desired trusted peers with any existing entries rather than unintentionally replacing peers you still need:

```powershell
ipfs config --json Peering.Peers '[{"ID":"peer-id","Addrs":["/ip4/203.0.113.10/tcp/4001/p2p/peer-id"]}]'
```

Replace the example address and peer ID with the operator's actual advertised multiaddress. A configured peer address should include the peer ID and a reachable transport address. Restart the daemon after configuration changes. Explicit peering helps maintain persistent trusted connections and can speed pin propagation without relying solely on public DHT discovery; it does not guarantee availability, and firewalls/VPN routing must allow the selected transport.

## How DCAS uses IPFS

When `DCAS_IPFS_API_URL` is configured, a public upload is encrypted by DCAS first. The backend pins the **encrypted envelope** to Kubo and records the returned raw IPFS CID under `ipfs.cid` in the DCAS manifest. The encryption key remains with the DCAS server; IPFS receives ciphertext, not the original plaintext.

If the DCAS storage nodes cannot retrieve a file, `GET /api/download/<cid>` may retrieve its envelope from the manifest's recorded IPFS CID, decrypt it on the server, and verify that the plaintext matches the DCAS content ID.

The API's `<cid>` path parameter is the **DCAS manifest CID**, not the raw IPFS CID, for all of these routes:

- `GET /api/download/<cid>` looks up the manifest and reads its `ipfs.cid` internally as a retrieval fallback.
- `POST /api/verify/<cid>/ipfs` looks up the manifest and verifies the IPFS envelope referenced by `ipfs.cid`.
- `POST /api/ipfs/pin/<cid>` looks up the manifest, pins its stored encrypted envelope, and updates the manifest with the returned `ipfs.cid`. This administrative retry route requires Admin authorization.

Pass the raw IPFS CID only to Kubo commands. DCAS API callers should always pass the corresponding DCAS manifest CID. Public uploads are pinned automatically when Kubo is configured; private/shared uploads are not published by this integration.

## Security and operations

- Keep Kubo's RPC API bound to loopback. Do not forward or proxy port 5001 publicly.
- Use only trusted static peer addresses or a controlled VPN for explicit peering; do not treat peer discovery as an authorization control.
- Public IPFS content is publicly addressable. DCAS pins an encrypted envelope, but the server's storage key is required to decrypt it. Securely back up that key and restrict access to the host.
- IPFS pinning is best-effort supplementary storage. Keep checking disk usage, Kubo connectivity, pin state, and independent backups.
- Blockchain metadata may store the raw IPFS CID. The blockchain transaction is public on its selected network; never publish private file contents or secrets in metadata.
