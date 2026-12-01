"""Optional Kubo RPC client for encrypted DCAS storage envelopes."""

import ipaddress
from urllib.parse import urlsplit

import requests


class IPFSStorageError(RuntimeError):
    """Raised when a Kubo request fails or returns invalid data."""


class IPFSClient:
    def __init__(
        self,
        api_url: str,
        timeout: float = 30,
        session: requests.Session | None = None,
    ):
        self.api_url = self._validate_api_url(api_url)
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.trust_env = False

    @staticmethod
    def _validate_api_url(api_url: str) -> str:
        parsed = urlsplit(api_url)
        if parsed.scheme != "http" or not parsed.hostname:
            raise IPFSStorageError("Kubo RPC must use HTTP on a loopback address.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise IPFSStorageError("Kubo RPC URL contains unsupported components.")
        try:
            loopback = parsed.hostname.lower() == "localhost" or ipaddress.ip_address(
                parsed.hostname
            ).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise IPFSStorageError("Kubo RPC is allowed only on loopback addresses.")
        if parsed.path not in ("", "/"):
            raise IPFSStorageError("Kubo RPC URL must be a base address, not an API path.")
        return api_url.rstrip("/")

    def _post(self, command: str, **kwargs):
        try:
            response = self.session.post(
                f"{self.api_url}/api/v0/{command}",
                timeout=self.timeout,
                **kwargs,
            )
            response.raise_for_status()
            return response
        except (requests.RequestException, OSError) as error:
            raise IPFSStorageError(f"Kubo {command} request failed: {error}") from error

    @staticmethod
    def _json(response, operation: str) -> dict:
        try:
            data = response.json()
        except ValueError as error:
            raise IPFSStorageError(f"Kubo {operation} returned invalid JSON.") from error
        if not isinstance(data, dict):
            raise IPFSStorageError(f"Kubo {operation} returned an invalid response.")
        return data

    def add_bytes(self, data: bytes, filename: str = "encrypted-envelope.bin") -> dict:
        if not isinstance(data, bytes):
            raise TypeError("IPFS add accepts bytes only.")
        if not isinstance(filename, str) or not filename:
            raise ValueError("An IPFS filename is required.")
        response = self._post(
            "add",
            params={"pin": "true", "cid-version": "1", "raw-leaves": "true"},
            files={"file": (filename, data, "application/octet-stream")},
        )
        try:
            payload = response.json()
        except ValueError as error:
            raise IPFSStorageError("Kubo add returned invalid JSON.") from error
        if isinstance(payload, list):
            payload = payload[-1] if payload else None
        if not isinstance(payload, dict):
            raise IPFSStorageError("Kubo add returned no CID.")
        cid = payload.get("Hash") or payload.get("Cid")
        if isinstance(cid, dict):
            cid = cid.get("/") or cid.get("cid")
        if not isinstance(cid, str) or not cid:
            raise IPFSStorageError("Kubo add returned no CID.")
        size = payload.get("Size")
        if size is None:
            size = len(data)
        else:
            try:
                size = int(size)
            except (TypeError, ValueError) as error:
                raise IPFSStorageError("Kubo add returned an invalid object size.") from error
        self.pin(cid)
        return {"cid": cid, "size": size}

    def pin(self, cid: str) -> dict:
        if not isinstance(cid, str) or not cid:
            raise ValueError("An IPFS CID is required.")
        payload = self._json(
            self._post("pin/add", params={"arg": cid}),
            "pin/add",
        )
        pins = payload.get("Pins")
        if (
            not isinstance(pins, list)
            or not all(isinstance(item, str) for item in pins)
            or cid not in pins
        ):
            raise IPFSStorageError("Kubo pin/add returned an invalid pin list.")
        return {"cid": cid, "pins": pins}

    def retrieve_bytes(self, cid: str) -> bytes:
        if not isinstance(cid, str) or not cid:
            raise ValueError("An IPFS CID is required.")
        response = self._post("cat", params={"arg": cid})
        return response.content

    def status(self) -> dict:
        identity = self._json(self._post("id"), "id")
        peer_data = self._json(self._post("swarm/peers"), "swarm/peers")
        peers = peer_data.get("Peers") or []
        peer_id = identity.get("ID")
        if not isinstance(peer_id, str) or not peer_id:
            raise IPFSStorageError("Kubo id returned no peer ID.")
        if not isinstance(peers, list):
            raise IPFSStorageError("Kubo swarm/peers returned an invalid peer list.")
        return {
            "enabled": True,
            "id": peer_id,
            "peer_count": len(peers),
        }
