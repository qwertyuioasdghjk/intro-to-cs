"""
Flask REST API for the Decentralized Content-Addressed Storage system.

Endpoints:
    GET    /                  Web dashboard
    POST   /api/upload         Upload a file
    POST   /api/check-hash     Check a file hash against public metadata
    GET    /api/folders        List/search public folders and their files
    POST   /api/folders        Create a public folder
    POST   /api/folders/<id>/files       Add a public file to a folder
    DELETE /api/folders/<id>/files/<cid> Remove a file from a folder
    DELETE /api/folders/<id>   Delete a folder without deleting its files
    GET    /api/files           List stored files
    GET    /api/file/<cid>      Get file info
    GET    /api/download/<cid>  Download a file
    POST   /api/verify/<cid>   Verify file integrity
    POST   /api/verify/<cid>/chunks     Verify individual chunks
    POST   /api/verify/<cid>/merkle/<n> Verify Merkle proof for chunk n
    POST   /api/verify/<cid>/nodes/<node_id>  Run a pairing-PoR node challenge
    POST   /api/verify/<cid>/audit      Full network audit
    GET    /api/network/status  Network status
    POST   /api/network/fail/<node_id>  Simulate node failure
    POST   /api/network/recover/<node_id>  Recover node
    GET    /api/audit-log       View audit log
    POST   /api/simulate/corrupt/<cid>/<n>  Simulate data corruption
"""

import io
import hashlib
import os
import json
import hmac
import re
import secrets
import ipaddress
import sqlite3
import threading
import tempfile
import time
from collections import defaultdict
from functools import wraps

from flask import Flask, jsonify, render_template, request, send_file
from eth_account.messages import encode_defunct
from eth_utils.exceptions import ValidationError
from pymongo.errors import PyMongoError
from werkzeug.exceptions import RequestEntityTooLarge
from web3 import Account, Web3

from ..storage.network import StorageNetwork
from ..verifier.verifier import IntegrityVerifier
from ..database.metadata import MetadataStore
from ..database.mongo_metadata import MongoMetadataStore
from ..database.protocols import MetadataStoreProtocol
from ..blockchain.registry import (
    BlockchainRegistrationConflict,
    BlockchainRegistry,
    BlockchainRegistryError,
    BlockchainTransactionPending,
    BlockchainTransactionValidationError,
)
from ..core.hashing import HashAlgorithm, HashEngine
from ..storage.encryption import StorageEncryptor, StorageEncryptionError
from ..storage.ipfs import IPFSClient, IPFSStorageError
from ..storage.por import PairingPoR

RATE_GROUP_BY_ENDPOINT = {
    "create_public_folder": "write",
    "add_file_to_public_folder": "write",
    "remove_file_from_public_folder": "write",
    "delete_public_folder": "write",
    "delete_file": "write",
    "wallet_challenge": "write",
    "upload_file": "write",
    "upload_text": "write",
    "confirm_wallet_registration": "write",
    "audit_file": "audit",
    "verify_file": "audit",
    "verify_chunks": "audit",
    "verify_merkle": "audit",
    "challenge_node": "challenge",
    "get_audit_log": "audit",
}


def create_app(
    network_dir: str = "./dcas_network",
    db_path: str = "dcas_metadata.db",
    num_nodes: int = 4,
    replication_factor: int = 2,
    mongodb_uri: str | None = None,
    mongodb_database: str | None = None,
    node_urls: dict[str, str] | None = None,
    blockchain_registry: BlockchainRegistry | None = None,
    ipfs_client: IPFSClient | None = None,
) -> Flask:
    """
    Create and configure the Flask application.

    Args:
        network_dir:        Base directory for storage nodes.
        db_path:            Path to the SQLite database when MongoDB is not configured.
        num_nodes:          Number of storage nodes.
        replication_factor: Legacy setting; PoR stores one shard per distinct node.
        node_urls:          Optional retrieval-service URLs keyed by node ID.
        mongodb_uri:        MongoDB URI; defaults to DCAS_MONGODB_URI.
        mongodb_database:   MongoDB database name; defaults to DCAS_MONGODB_DATABASE or "dcas".

    Returns:
        A configured Flask app.
    """
    app = Flask(__name__)

    def integer_setting(name: str, default: int, *, allow_zero: bool = False) -> int:
        raw_value = os.environ.get(name)
        try:
            value = default if raw_value is None else int(raw_value)
        except ValueError as error:
            raise ValueError(f"{name} must be an integer.") from error
        if value < 0 or (value == 0 and not allow_zero):
            qualifier = "non-negative" if allow_zero else "positive"
            raise ValueError(f"{name} must be {qualifier}.")
        return value

    app.config["MAX_CONTENT_LENGTH"] = (
        integer_setting("DCAS_MAX_UPLOAD_MB", 25) * 1024 * 1024
    )
    app.config["DCAS_MAX_STORAGE_BYTES"] = (
        integer_setting("DCAS_MAX_STORAGE_MB", 1024) * 1024 * 1024
    )
    app.config["DCAS_ENABLE_RATE_LIMIT"] = (
        os.environ.get("DCAS_ENABLE_RATE_LIMIT", "1") == "1"
    )
    app.config["DCAS_TRUST_PROXY"] = os.environ.get("DCAS_TRUST_PROXY", "0") == "1"
    app.config["DCAS_ADMIN_RATE_LIMIT"] = integer_setting(
        "DCAS_ADMIN_RATE_LIMIT", 10
    )
    app.config["DCAS_WRITE_RATE_LIMIT"] = integer_setting(
        "DCAS_WRITE_RATE_LIMIT", 30
    )
    app.config["DCAS_RATE_LIMIT_LOCALHOST"] = (
        os.environ.get("DCAS_RATE_LIMIT_LOCALHOST", "1") != "0"
    )
    app.config["DCAS_ADMIN_TOKEN"] = os.environ.get("DCAS_ADMIN_TOKEN", "")
    app.config["DCAS_APP_TOKEN"] = os.environ.get("DCAS_APP_TOKEN", "")
    app.config["DCAS_APP_RATE_LIMIT"] = integer_setting(
        "DCAS_APP_RATE_LIMIT", 10
    )
    app.config["DCAS_ACCESS_TOKEN"] = os.environ.get("DCAS_ACCESS_TOKEN", "")
    app.config["DCAS_ENABLE_CHAOS"] = os.environ.get("DCAS_ENABLE_CHAOS") == "1"
    app.config["DCAS_GLOBAL_STORAGE_QUOTA_BYTES"] = integer_setting(
        "DCAS_GLOBAL_STORAGE_QUOTA_BYTES", 0, allow_zero=True
    )
    app.config["DCAS_RATE_LIMIT_WINDOW_SECONDS"] = integer_setting(
        "DCAS_RATE_LIMIT_WINDOW_SECONDS", 60
    )
    app.config["DCAS_RATE_LIMITS"] = {
        "audit": integer_setting("DCAS_RATE_LIMIT_AUDIT", 30),
        "challenge": integer_setting("DCAS_RATE_LIMIT_CHALLENGE", 60),
    }

    rate_buckets: defaultdict[tuple[str, str], list[float]] = defaultdict(list)
    rate_limit_lock = threading.Lock()
    quota_lock = threading.Lock()
    wallet_challenges: dict[str, dict] = {}
    wallet_challenge_lock = threading.Lock()
    app.extensions["dcas_rate_limit_buckets"] = rate_buckets

    def is_public_wallet_request() -> bool:
        if request.endpoint in {
            "network_status",
            "blockchain_status",
            "confirm_wallet_registration",
            "wallet_challenge",
        }:
            return True
        if request.endpoint in {
            "create_public_folder",
            "add_file_to_public_folder",
            "remove_file_from_public_folder",
            "delete_public_folder",
            "delete_file",
        }:
            return all(
                request.headers.get(header)
                for header in (
                    "X-Wallet-Address",
                    "X-Wallet-Nonce",
                    "X-Wallet-Signature",
                )
            )
        if request.endpoint == "upload_file":
            return request.form.get("registration_mode") == "wallet"
        if request.endpoint == "upload_text":
            data = request.get_json(silent=True)
            return isinstance(data, dict) and data.get("registration_mode") == "wallet"
        return False

    @app.errorhandler(RequestEntityTooLarge)
    def handle_payload_too_large(_error):
        return jsonify({"error": "File exceeds maximum upload size"}), 413

    @app.before_request
    def enforce_rate_limits():
        if not app.config["DCAS_ENABLE_RATE_LIMIT"]:
            return None

        app_token = app.config["DCAS_APP_TOKEN"]
        supplied_app_token = request.headers.get("X-App-Token", "")
        app_token_authorized = not app_token or hmac.compare_digest(
            supplied_app_token, app_token
        )
        requires_app_token = (
            request.path.startswith("/api/")
            and request.path != "/api/health"
            and bool(app_token)
            and not is_public_wallet_request()
        )
        admin_status_token_supplied = (
            request.headers.get("X-Admin-Token") is not None
            or request.headers.get("Authorization", "").lower().startswith("bearer ")
        )
        if requires_app_token and not app_token_authorized:
            group = "app_auth"
            limit = app.config["DCAS_APP_RATE_LIMIT"]
        elif request.endpoint == "admin_status" and admin_status_token_supplied:
            group = "admin_status"
            limit = app.config["DCAS_ADMIN_RATE_LIMIT"]
        else:
            group = RATE_GROUP_BY_ENDPOINT.get(request.endpoint)
            if group is None:
                return None
            if group == "write":
                limit = app.config["DCAS_WRITE_RATE_LIMIT"]
            else:
                limit = app.config["DCAS_RATE_LIMITS"][group]

        if group is None:
            return None

        client_ip = request.remote_addr or "unknown"
        if app.config["DCAS_TRUST_PROXY"]:
            forwarded_for = request.headers.get("X-Forwarded-For")
            forwarded_ip = (
                forwarded_for.split(",", 1)[0].strip() if forwarded_for else ""
            )
            client_ip = forwarded_ip or client_ip
        if not app.config["DCAS_RATE_LIMIT_LOCALHOST"]:
            try:
                if ipaddress.ip_address(client_ip).is_loopback:
                    return None
            except ValueError:
                pass

        now = time.monotonic()
        window = app.config["DCAS_RATE_LIMIT_WINDOW_SECONDS"]
        bucket_key = (client_ip, group)
        cutoff = now - window
        with rate_limit_lock:
            if bucket_key not in rate_buckets and len(rate_buckets) >= 10000:
                for existing_key, timestamps in list(rate_buckets.items()):
                    timestamps[:] = [stamp for stamp in timestamps if stamp > cutoff]
                    if not timestamps:
                        del rate_buckets[existing_key]
                if len(rate_buckets) >= 10000:
                    response = jsonify({"error": "Rate limit exceeded. Try again later."})
                    response.status_code = 429
                    response.headers["Retry-After"] = str(window)
                    return response

            timestamps = rate_buckets[bucket_key]
            timestamps[:] = [stamp for stamp in timestamps if stamp > cutoff]
            if len(timestamps) >= limit:
                retry_after = max(1, int(window - (now - timestamps[0])))
                response = jsonify({"error": "Rate limit exceeded. Try again later."})
                response.status_code = 429
                response.headers["Retry-After"] = str(retry_after)
                return response
            timestamps.append(now)
        return None

    @app.before_request
    def require_app_invite():
        app_token = app.config["DCAS_APP_TOKEN"]
        if (
            app_token
            and request.path.startswith("/api/")
            and request.path != "/api/health"
            and not is_public_wallet_request()
            and not hmac.compare_digest(
                request.headers.get("X-App-Token", ""),
                app_token,
            )
        ):
            return jsonify({"error": "A valid app invite code is required."}), 401
        return None

    @app.after_request
    def set_security_headers(response):
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if request.path == "/api/admin/status":
            response.headers["Cache-Control"] = "no-store"
        return response

    if num_nodes < 3:
        raise ValueError("The 2-of-3 PoR storage mode requires at least three nodes.")
    if replication_factor < 1:
        raise ValueError("The legacy replication setting must be positive.")

    # Initialize components
    pairing_por = PairingPoR.from_config(network_dir)
    network = StorageNetwork(
        base_dir=network_dir,
        num_nodes=num_nodes,
        replication_factor=1,
        node_urls=node_urls,
        pairing_por=pairing_por,
    )
    storage_encryptor = StorageEncryptor.from_config(network.base_dir)
    verifier = IntegrityVerifier(
        network,
        storage_encryptor=storage_encryptor,
        pairing_por_required=True,
    )
    mongodb_uri = mongodb_uri if mongodb_uri is not None else os.environ.get("DCAS_MONGODB_URI")
    mongodb_database = (
        mongodb_database
        if mongodb_database is not None
        else os.environ.get("DCAS_MONGODB_DATABASE", "dcas")
    )
    metadata: MetadataStoreProtocol = (
        MongoMetadataStore(mongodb_uri, mongodb_database)
        if mongodb_uri
        else MetadataStore(db_path)
    )
    blockchain_registry = (
        blockchain_registry
        if blockchain_registry is not None
        else BlockchainRegistry.from_env()
    )
    ipfs_api_url = os.environ.get("DCAS_IPFS_API_URL", "").strip()
    if ipfs_client is None and ipfs_api_url:
        ipfs_client = IPFSClient(ipfs_api_url)
    app.extensions["dcas"] = {
        "network": network,
        "storage_encryptor": storage_encryptor,
        "pairing_por": pairing_por,
        "verifier": verifier,
        "metadata": metadata,
        "blockchain_registry": blockchain_registry,
        "ipfs_client": ipfs_client,
    }

    @app.route("/")
    def index():
        """Serve the DCAS web dashboard."""
        return render_template("index.html")

    @app.route("/api/health", methods=["GET"])
    def health():
        """Expose a minimal unauthenticated health check for host orchestration."""
        return jsonify({"status": "ok"})

    @app.route("/api/overview", methods=["GET"])
    def overview():
        """Return basic public service status for desktop-client setup validation."""
        return jsonify({
            "status": "ok",
            "public_file_count": len(metadata.list_files()),
            "network": network.get_network_status(),
        })

    def request_token() -> str:
        authorization = request.headers.get("Authorization", "")
        scheme, separator, token = authorization.partition(" ")
        return token.strip() if separator and scheme.lower() == "bearer" else ""

    def admin_token_values() -> list[str]:
        values = [request_token(), request.headers.get("X-Admin-Token", "").strip()]
        return [value for value in values if value]

    def is_admin_authorized() -> bool:
        configured_token = app.config["DCAS_ADMIN_TOKEN"]
        if not configured_token:
            return False
        return any(
            hmac.compare_digest(token, configured_token)
            for token in admin_token_values()
        )

    @app.route("/api/admin/status", methods=["GET"])
    def admin_status():
        """Report admin configuration and whether this request is authorized."""
        return jsonify({
            "admin_configured": bool(app.config["DCAS_ADMIN_TOKEN"]),
            "authorized": is_admin_authorized(),
            "chaos_enabled": app.config["DCAS_ENABLE_CHAOS"],
        })

    def authorization_error():
        if not admin_token_values() and not request.headers.get("X-Access-Token"):
            return jsonify({"error": "Authorization is required."}), 401
        return jsonify({"error": "The supplied authorization is invalid or insufficient."}), 403

    def valid_wallet_target(method: str, path: str) -> bool:
        if "?" in path or "#" in path:
            return False
        if method == "POST" and path == "/api/folders":
            return True
        if method == "DELETE" and re.fullmatch(r"/api/file/[^/]+", path):
            return True
        if method == "DELETE" and re.fullmatch(r"/api/folders/[^/]+", path):
            return True
        if method == "POST" and re.fullmatch(r"/api/folders/[^/]+/files", path):
            return True
        return method == "DELETE" and re.fullmatch(
            r"/api/folders/[^/]+/files/[^/]+",
            path,
        ) is not None

    def wallet_action_message(
        origin: str,
        address: str,
        method: str,
        path: str,
        body_digest: str,
        nonce: str,
        expires_at: int,
    ) -> str:
        return (
            "DCAS wallet authorization\n"
            f"Origin: {origin}\n"
            f"Wallet: {address}\n"
            f"Action: {method} {path}\n"
            f"Body SHA-256: {body_digest}\n"
            f"Nonce: {nonce}\n"
            f"Expires: {expires_at}"
        )

    def signed_wallet_address():
        address = request.headers.get("X-Wallet-Address", "").strip()
        nonce = request.headers.get("X-Wallet-Nonce", "").strip()
        signature = request.headers.get("X-Wallet-Signature", "").strip()
        if not Web3.is_address(address) or not nonce or not signature:
            return None, (jsonify({"error": "A valid wallet signature is required."}), 401)

        with wallet_challenge_lock:
            challenge = wallet_challenges.get(nonce)
        if challenge is None or challenge["expires_at"] < int(time.time()):
            return None, (jsonify({"error": "Wallet authorization expired. Please retry."}), 401)

        body_digest = hashlib.sha256(request.get_data(cache=True)).hexdigest()
        if (
            challenge["method"] != request.method
            or challenge["path"] != request.path
            or challenge["body_digest"] != body_digest
            or challenge["address"].lower() != address.lower()
        ):
            return None, (jsonify({"error": "Wallet authorization does not match this request."}), 403)

        message = wallet_action_message(
            challenge["origin"],
            challenge["address"],
            challenge["method"],
            challenge["path"],
            challenge["body_digest"],
            nonce,
            challenge["expires_at"],
        )
        try:
            recovered_address = Account.recover_message(
                encode_defunct(text=message),
                signature=signature,
            )
        except (TypeError, ValueError, ValidationError):
            return None, (jsonify({"error": "Wallet signature is invalid."}), 401)
        if recovered_address.lower() != address.lower():
            return None, (jsonify({"error": "Wallet signature does not match the supplied address."}), 403)

        with wallet_challenge_lock:
            if wallet_challenges.get(nonce) != challenge:
                return None, (jsonify({"error": "Wallet authorization was already used."}), 401)
            del wallet_challenges[nonce]
        return Web3.to_checksum_address(address), None

    def wallet_owner_of_file(cid: str) -> str | None:
        manifest = metadata.get_manifest(cid)
        if not isinstance(manifest, dict):
            return None
        registration = manifest.get("wallet_registration")
        blockchain = manifest.get("blockchain")
        if (
            not isinstance(registration, dict)
            or registration.get("status") != "confirmed"
            or not isinstance(blockchain, dict)
        ):
            return None
        owner = registration.get("wallet_address")
        registered_by = blockchain.get("registered_by")
        if (
            not isinstance(owner, str)
            or not Web3.is_address(owner)
            or not isinstance(registered_by, str)
            or not Web3.is_address(registered_by)
            or owner.lower() != registered_by.lower()
        ):
            return None
        return Web3.to_checksum_address(owner)

    def public_file_info(file_info: dict) -> dict:
        wallet_owner = wallet_owner_of_file(file_info["cid"])
        return {**file_info, "wallet_owner": wallet_owner}

    def require_wallet_owner(expected_owner: str | None):
        if is_admin_authorized():
            return None, None
        wallet_address, error = signed_wallet_address()
        if error:
            return None, error
        if (
            expected_owner is None
            or not Web3.is_address(expected_owner)
            or wallet_address.lower() != expected_owner.lower()
        ):
            return None, (
                jsonify({"error": "Only the owner or Admin Mode can manage this item."}),
                403,
            )
        return wallet_address, None

    def is_access_authorized() -> bool:
        configured_token = app.config["DCAS_ACCESS_TOKEN"]
        if not configured_token:
            return True
        tokens = [request_token(), request.headers.get("X-Access-Token", "").strip()]
        return is_admin_authorized() or any(
            token and hmac.compare_digest(token, configured_token)
            for token in tokens
        )

    def serialize_quota_upload(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            with quota_lock:
                return view(*args, **kwargs)

        return wrapped

    def quota_error(
        incoming_size: int,
        *,
        replacing_cid: str | None = None,
    ) -> tuple[dict, int] | None:
        global_quota = app.config["DCAS_GLOBAL_STORAGE_QUOTA_BYTES"]
        replaced_file = metadata.get_file_info(replacing_cid) if replacing_cid else None
        global_used = sum(
            item["total_size"] for item in metadata.list_files(include_private=True)
        )
        if replaced_file:
            global_used -= replaced_file["total_size"]
        if global_used + incoming_size > app.config["DCAS_MAX_STORAGE_BYTES"]:
            return {"error": "Maximum storage capacity exceeded."}, 507
        if global_quota:
            if global_used + incoming_size > global_quota:
                return {"error": "Global storage quota exceeded."}, 507

        return None

    def download_response(file_data: bytes, filename: str):
        sanitized_filename = "".join(
            character
            for character in filename
            if character not in '"\r\n/\\' and 32 <= ord(character) < 127
        ).strip() or "download"
        response = send_file(
            io.BytesIO(file_data),
            download_name=sanitized_filename,
            as_attachment=True,
        )
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{sanitized_filename}"'
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def private_file_response(cid: str):
        info = metadata.get_file_info(cid)
        if info and info.get("space_id"):
            return jsonify({"error": "File not found"}), 404
        return None

    def is_wallet_registration_pending(cid: str) -> bool:
        manifest = metadata.get_manifest(cid)
        registration = manifest.get("wallet_registration") if manifest else None
        return (
            isinstance(registration, dict)
            and registration.get("status") == "pending"
        )

    def retire_replaced_chunks(old_manifest: dict | None, cid: str):
        if old_manifest is None:
            return
        referenced_hashes = set()
        for file_info in metadata.list_files(include_private=True):
            if file_info["cid"] == cid:
                continue
            other_manifest = metadata.get_manifest(file_info["cid"])
            if other_manifest is not None:
                referenced_hashes.update(
                    placement["chunk_hash"]
                    for placement in other_manifest.get("placements", [])
                )
        network.delete_file_chunks(old_manifest, referenced_hashes)

    def upload_registration_error(mode: str, wallet_address: str):
        if mode not in ("admin", "wallet"):
            return jsonify({"error": "Registration mode must be 'admin' or 'wallet'."}), 400
        registry = app.extensions["dcas"]["blockchain_registry"]
        if registry is None:
            if mode == "wallet":
                return jsonify({"error": "The blockchain registry is not configured."}), 503
            return None
        if mode == "wallet":
            if not Web3.is_address(wallet_address):
                return jsonify({"error": "A valid connected wallet address is required."}), 400
            return None
        if not is_admin_authorized():
            return authorization_error()
        if not registry.signer_available:
            return jsonify({
                "error": "Admin-relayed registration requires DCAS_BLOCKCHAIN_PRIVATE_KEY."
            }), 503
        return None

    def assert_upload_cid_owner(cid: str, mode: str, wallet_address: str):
        registry = app.extensions["dcas"]["blockchain_registry"]
        if mode != "wallet" or registry is None:
            return None
        try:
            registry.check_cid_owner(cid, wallet_address)
        except BlockchainRegistrationConflict as error:
            return jsonify({"error": str(error)}), 409
        except BlockchainRegistryError as error:
            return jsonify({"error": str(error)}), 503
        return None

    def pin_manifest_to_ipfs(manifest: dict, encrypted_data: bytes | None = None):
        client = app.extensions["dcas"]["ipfs_client"]
        if client is None:
            return None, None
        if encrypted_data is None:
            encrypted_data = network.retrieve_file(manifest)
        if encrypted_data is None:
            return None, (
                jsonify({
                    "error": "File is stored, but DCAS could not retrieve it to pin to IPFS.",
                    "cid": manifest["cid"]["cid"],
                    "retry_endpoint": f"/api/ipfs/pin/{manifest['cid']['cid']}",
                }),
                503,
            )
        try:
            result = client.add_bytes(
                encrypted_data,
                filename=manifest.get("filename") or "encrypted-envelope.bin",
            )
            manifest["ipfs"] = {"cid": result["cid"], "size": result["size"]}
            if not metadata.update_manifest(manifest):
                return None, (
                    jsonify({"error": "IPFS pin succeeded but manifest metadata could not be updated."}),
                    500,
                )
            metadata.log_event(
                "IPFS_PIN",
                manifest["cid"]["cid"],
                manifest.get("filename"),
                f"Encrypted envelope pinned as {result['cid']}",
            )
            return result, None
        except IPFSStorageError as error:
            app.logger.exception("IPFS pin failed.")
            return None, (
                jsonify({
                    "error": str(error),
                    "cid": manifest["cid"]["cid"],
                    "retry_endpoint": f"/api/ipfs/pin/{manifest['cid']['cid']}",
                }),
                503,
            )

    def complete_upload_registration(
        manifest: dict,
        mode: str,
        wallet_address: str,
    ):
        registry = app.extensions["dcas"]["blockchain_registry"]
        if registry is None:
            return None, None
        try:
            if mode == "wallet":
                result = registry.prepare_user_registration(manifest, wallet_address)
                manifest["wallet_registration"] = {
                    "status": "pending",
                    "wallet_address": result["from"],
                }
                if not metadata.update_manifest(
                    manifest,
                    owner="Pending wallet registration",
                ):
                    return None, (
                        jsonify({"error": "The staged wallet registration could not be saved."}),
                        500,
                    )
                metadata.log_event(
                    "BLOCKCHAIN_PREPARE",
                    manifest["cid"]["cid"],
                    manifest.get("filename"),
                    f"Prepared user-signed registration for {result['from']}",
                )
                return result, None

            result = registry.register_manifest(manifest)
            result["owner"] = result.get("registered_by")
            result["tx_hash"] = result.get("transaction_hash")
            manifest["owner"] = result.get("registered_by")
            manifest["blockchain"] = result
            if not metadata.update_manifest(
                manifest,
                owner=result.get("registered_by"),
            ):
                return None, (
                    jsonify({"error": "The blockchain transaction succeeded but its metadata could not be saved."}),
                    500,
                )
            metadata.log_event(
                "BLOCKCHAIN_REGISTER",
                manifest["cid"]["cid"],
                manifest.get("filename"),
                f"Public file registered by {result.get('registered_by', 'Admin')}",
            )
            return result, None
        except BlockchainRegistrationConflict as error:
            return None, (jsonify({"error": str(error)}), 409)
        except BlockchainTransactionValidationError as error:
            return None, (jsonify({"error": str(error)}), 400)
        except BlockchainRegistryError as error:
            app.logger.exception("Blockchain registration failed.")
            return None, (
                jsonify({
                    "error": str(error),
                    "cid": manifest["cid"]["cid"],
                    "retry_endpoint": f"/api/blockchain/register/{manifest['cid']['cid']}",
                }),
                503,
            )

    def add_upload_registration_result(response: dict, result: dict | None, mode: str):
        if result is None:
            return
        if mode == "wallet":
            response["wallet_registration"] = result
            response["dcas_cid"] = result.get("dcas_cid")
            response["ipfs_cid"] = result.get("ipfs_cid")
            response["contract_address"] = result.get("contract_address")
            response["abi"] = result.get("abi")
            response["args"] = result.get("args")
            response["data"] = result.get("data")
            response["message"] = "File staged. Confirm the registration in your wallet."
        else:
            response["blockchain"] = result

    # ── Upload ──────────────────────────────────────────────────────

    @app.route("/api/wallet/challenge", methods=["POST"])
    def wallet_challenge():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "A JSON request body is required."}), 400
        address = data.get("wallet_address")
        method = data.get("method")
        path = data.get("path")
        body = data.get("body")
        if (
            not isinstance(address, str)
            or not Web3.is_address(address)
            or not isinstance(method, str)
            or not isinstance(path, str)
            or not isinstance(body, str)
        ):
            return jsonify({"error": "Invalid wallet authorization details."}), 400
        if len(path) > 512 or len(body.encode("utf-8")) > 65536:
            return jsonify({"error": "Wallet authorization request is too large."}), 400
        if not valid_wallet_target(method, path):
            return jsonify({"error": "This wallet action is not supported."}), 400

        address = Web3.to_checksum_address(address)
        expires_at = int(time.time()) + 180
        nonce = secrets.token_urlsafe(24)
        origin = request.host_url.rstrip("/")
        body_digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        challenge = {
            "address": address,
            "method": method,
            "path": path,
            "body_digest": body_digest,
            "origin": origin,
            "expires_at": expires_at,
        }
        with wallet_challenge_lock:
            for existing_nonce, existing in list(wallet_challenges.items()):
                if existing["expires_at"] < int(time.time()):
                    del wallet_challenges[existing_nonce]
            if len(wallet_challenges) >= 10000:
                return jsonify({"error": "Wallet authorization is busy. Please retry shortly."}), 503
            wallet_challenges[nonce] = challenge

        message = wallet_action_message(
            origin,
            address,
            method,
            path,
            body_digest,
            nonce,
            expires_at,
        )
        return jsonify({"nonce": nonce, "message": message, "expires_at": expires_at})

    @app.route("/api/upload", methods=["POST"])
    @serialize_quota_upload
    def upload_file():
        """Upload a file to the decentralized network."""
        registration_mode = request.form.get("registration_mode", "admin")
        wallet_address = request.form.get("wallet_address", "").strip()
        if registration_mode != "wallet" and not is_access_authorized():
            return authorization_error()
        registration_error = upload_registration_error(registration_mode, wallet_address)
        if registration_error:
            return registration_error
        if "file" not in request.files:
            return jsonify({"error": "No file part in request"}), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({"error": "No selected file"}), 400

        owner = (
            "Pending wallet registration"
            if registration_mode == "wallet"
            else request.form.get("owner", "system")
        )
        tags_str = request.form.get("tags", "[]")
        try:
            tags = json.loads(tags_str)
        except json.JSONDecodeError:
            tags = []

        # Read file data
        file_data = file.read()
        source_fingerprint = storage_encryptor.fingerprint(file_data)
        if metadata.has_shared_source_fingerprint(source_fingerprint):
            return jsonify({"error": "This content belongs to a shared space and cannot be uploaded publicly"}), 409
        source_cid = network.cid_generator.generate(file_data)
        existing = metadata.get_file_info(source_cid.cid_string)
        old_manifest = metadata.get_manifest(source_cid.cid_string)
        if existing and existing.get("space_id"):
            return jsonify({"error": "This content belongs to a shared space and cannot be replaced"}), 409
        ownership_error = assert_upload_cid_owner(
            source_cid.cid_string,
            registration_mode,
            wallet_address,
        )
        if ownership_error:
            return ownership_error
        if (
            old_manifest
            and old_manifest.get("storage_encrypted")
            and old_manifest.get("cid_hash_is_client_content")
            and isinstance(old_manifest.get("por"), dict)
            and old_manifest["por"].get("scheme") == PairingPoR.SCHEME
        ):
            old_manifest["filename"] = file.filename
            if registration_mode == "wallet":
                old_manifest["wallet_registration"] = {
                    "status": "pending",
                    "wallet_address": wallet_address,
                }
            metadata.store_manifest(old_manifest, owner=owner, tags=tags)
            ipfs_result, ipfs_error = pin_manifest_to_ipfs(old_manifest)
            if ipfs_error:
                return ipfs_error
            blockchain_result, blockchain_error = complete_upload_registration(
                old_manifest,
                registration_mode,
                wallet_address,
            )
            if blockchain_error:
                return blockchain_error
            response = {
                "message": "File uploaded and distributed successfully.",
                "cid": old_manifest["cid"]["cid"],
                "hash_digest": old_manifest["cid"]["hash_digest"],
                "filename": old_manifest["filename"],
                "total_size": old_manifest["total_size"],
                "chunk_count": old_manifest["chunk_count"],
                "merkle_root": old_manifest["merkle_root"],
                "replication_factor": old_manifest["replication_factor"],
            }
            add_upload_registration_result(response, blockchain_result, registration_mode)
            if ipfs_result is not None:
                response["ipfs"] = ipfs_result
            return jsonify(response), 201

        quota_failure = quota_error(
            len(file_data),
            replacing_cid=source_cid.cid_string,
        )
        if quota_failure:
            return jsonify(quota_failure[0]), quota_failure[1]

        # Encrypt before storage-node distribution; PoR tags cover ciphertext shards.
        try:
            stored_data = storage_encryptor.encrypt(file_data)
            manifest = network.store_por_bytes(
                stored_data,
                filename=file.filename,
                cid_override=source_cid,
            )
        except RuntimeError as error:
            return jsonify({"error": str(error)}), 503
        except (OSError, sqlite3.Error):
            app.logger.exception("File upload failed during storage.")
            return jsonify({"error": "Upload failed due to a storage error."}), 500
        manifest["storage_size"] = manifest["total_size"]
        manifest["total_size"] = len(file_data)
        manifest["storage_encrypted"] = True
        manifest["cid_hash_is_client_content"] = True
        manifest["source_fingerprint"] = source_fingerprint
        if registration_mode == "wallet":
            manifest["wallet_registration"] = {
                "status": "pending",
                "wallet_address": wallet_address,
            }

        # Store manifest in metadata DB
        try:
            metadata.store_manifest(manifest, owner=owner, tags=tags)
        except (OSError, sqlite3.Error, PyMongoError):
            app.logger.exception("File upload failed while saving metadata.")
            return jsonify({"error": "Upload failed while saving file metadata."}), 500
        retire_replaced_chunks(old_manifest, manifest["cid"]["cid"])

        ipfs_result, ipfs_error = pin_manifest_to_ipfs(manifest, stored_data)
        if ipfs_error:
            return ipfs_error
        blockchain_result, blockchain_error = complete_upload_registration(
            manifest,
            registration_mode,
            wallet_address,
        )
        if blockchain_error:
            return blockchain_error

        response = {
            "message": "File uploaded and distributed successfully.",
            "cid": manifest["cid"]["cid"],
            "hash_digest": manifest["cid"]["hash_digest"],
            "filename": manifest["filename"],
            "total_size": manifest["total_size"],
            "chunk_count": manifest["chunk_count"],
            "merkle_root": manifest["merkle_root"],
            "replication_factor": manifest["replication_factor"],
        }
        add_upload_registration_result(response, blockchain_result, registration_mode)
        if ipfs_result is not None:
            response["ipfs"] = ipfs_result
        return jsonify(response), 201

    # ── Upload raw text ─────────────────────────────────────────────

    @app.route("/api/upload/text", methods=["POST"])
    @serialize_quota_upload
    def upload_text():
        """Upload text content directly."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "content" not in data:
            return jsonify({"error": "Missing 'content' field"}), 400
        registration_mode = data.get("registration_mode", "admin")
        wallet_address = data.get("wallet_address", "")
        if not isinstance(registration_mode, str) or not isinstance(wallet_address, str):
            return jsonify({"error": "Invalid wallet registration options."}), 400
        if registration_mode != "wallet" and not is_access_authorized():
            return authorization_error()
        wallet_address = wallet_address.strip()
        registration_error = upload_registration_error(registration_mode, wallet_address)
        if registration_error:
            return registration_error
        if not isinstance(data["content"], str):
            return jsonify({"error": "'content' must be a string"}), 400

        content = data["content"].encode("utf-8")
        filename = data.get("filename", "text_upload.txt")
        owner = (
            "Pending wallet registration"
            if registration_mode == "wallet"
            else data.get("owner", "system")
        )
        if not isinstance(filename, str) or not isinstance(owner, str):
            return jsonify({"error": "'filename' and 'owner' must be strings"}), 400

        source_fingerprint = storage_encryptor.fingerprint(content)
        if metadata.has_shared_source_fingerprint(source_fingerprint):
            return jsonify({"error": "This content belongs to a shared space and cannot be uploaded publicly"}), 409
        source_cid = network.cid_generator.generate(content)
        existing = metadata.get_file_info(source_cid.cid_string)
        old_manifest = metadata.get_manifest(source_cid.cid_string)
        if existing and existing.get("space_id"):
            return jsonify({"error": "This content belongs to a shared space and cannot be replaced"}), 409
        ownership_error = assert_upload_cid_owner(
            source_cid.cid_string,
            registration_mode,
            wallet_address,
        )
        if ownership_error:
            return ownership_error
        if (
            old_manifest
            and old_manifest.get("storage_encrypted")
            and old_manifest.get("cid_hash_is_client_content")
            and isinstance(old_manifest.get("por"), dict)
            and old_manifest["por"].get("scheme") == PairingPoR.SCHEME
        ):
            old_manifest["filename"] = filename
            if registration_mode == "wallet":
                old_manifest["wallet_registration"] = {
                    "status": "pending",
                    "wallet_address": wallet_address,
                }
            metadata.store_manifest(old_manifest, owner=owner)
            ipfs_result, ipfs_error = pin_manifest_to_ipfs(old_manifest)
            if ipfs_error:
                return ipfs_error
            blockchain_result, blockchain_error = complete_upload_registration(
                old_manifest,
                registration_mode,
                wallet_address,
            )
            if blockchain_error:
                return blockchain_error
            response = {
                "message": "Text uploaded successfully.",
                "cid": old_manifest["cid"]["cid"],
                "hash_digest": old_manifest["cid"]["hash_digest"],
                "filename": filename,
                "total_size": old_manifest["total_size"],
                "chunk_count": old_manifest["chunk_count"],
                "merkle_root": old_manifest["merkle_root"],
            }
            add_upload_registration_result(response, blockchain_result, registration_mode)
            if ipfs_result is not None:
                response["ipfs"] = ipfs_result
            return jsonify(response), 201

        quota_failure = quota_error(
            len(content),
            replacing_cid=source_cid.cid_string,
        )
        if quota_failure:
            return jsonify(quota_failure[0]), quota_failure[1]

        try:
            stored_data = storage_encryptor.encrypt(content)
            manifest = network.store_por_bytes(
                stored_data,
                filename=filename,
                cid_override=source_cid,
            )
        except RuntimeError as error:
            return jsonify({"error": str(error)}), 503
        manifest["storage_size"] = manifest["total_size"]
        manifest["total_size"] = len(content)
        manifest["storage_encrypted"] = True
        manifest["cid_hash_is_client_content"] = True
        manifest["source_fingerprint"] = source_fingerprint
        if registration_mode == "wallet":
            manifest["wallet_registration"] = {
                "status": "pending",
                "wallet_address": wallet_address,
            }
        metadata.store_manifest(manifest, owner=owner)
        retire_replaced_chunks(old_manifest, manifest["cid"]["cid"])

        ipfs_result, ipfs_error = pin_manifest_to_ipfs(manifest, stored_data)
        if ipfs_error:
            return ipfs_error
        blockchain_result, blockchain_error = complete_upload_registration(
            manifest,
            registration_mode,
            wallet_address,
        )
        if blockchain_error:
            return blockchain_error

        response = {
            "message": "Text uploaded successfully.",
            "cid": manifest["cid"]["cid"],
            "hash_digest": manifest["cid"]["hash_digest"],
            "filename": filename,
            "total_size": manifest["total_size"],
            "chunk_count": manifest["chunk_count"],
            "merkle_root": manifest["merkle_root"],
        }
        add_upload_registration_result(response, blockchain_result, registration_mode)
        if ipfs_result is not None:
            response["ipfs"] = ipfs_result
        return jsonify(response), 201

    # ── List files ──────────────────────────────────────────────────

    @app.route("/api/files", methods=["GET"])
    def list_files():
        """List all stored files."""
        owner = request.args.get("owner")
        files = metadata.list_files(owner=owner)
        files = [file for file in files if not is_wallet_registration_pending(file["cid"])]
        files = [public_file_info(file) for file in files]
        return jsonify({"files": files, "count": len(files)})

    @app.route("/api/folders", methods=["GET"])
    def list_public_folders():
        """List public folders and their public files, optionally searching both."""
        query = request.args.get("q", "").strip().casefold()
        folders = []
        for folder in metadata.list_public_folders():
            files = [
                public_file_info(file)
                for file in metadata.list_public_folder_files(folder["folder_id"])
                if not is_wallet_registration_pending(file["cid"])
            ]
            folder_matches = (
                not query
                or query in folder["name"].casefold()
                or query in folder["description"].casefold()
            )
            matching_files = [
                file
                for file in files
                if query in file["filename"].casefold()
                or query in file["cid"].casefold()
            ]
            if query and not folder_matches and not matching_files:
                continue
            folders.append({
                **folder,
                "files": files if folder_matches else matching_files,
                "file_count": len(files),
            })
        return jsonify({"folders": folders, "count": len(folders)})

    @app.route("/api/folders", methods=["POST"])
    def create_public_folder():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("name"), str):
            return jsonify({"error": "A folder name is required."}), 400
        name = data["name"].strip()
        description = data.get("description", "")
        if not name or len(name) > 120:
            return jsonify({"error": "Folder name must be between 1 and 120 characters."}), 400
        if not isinstance(description, str) or len(description) > 500:
            return jsonify({"error": "Folder description must be at most 500 characters."}), 400

        if is_admin_authorized():
            owner = None
        else:
            owner, error = signed_wallet_address()
            if error:
                return error

        folder_id = secrets.token_urlsafe(12)
        metadata.create_public_folder(folder_id, name, description.strip(), owner)
        metadata.log_event("PUBLIC_FOLDER_CREATE", details="Public folder created")
        return jsonify({
            "folder_id": folder_id,
            "name": name,
            "description": description.strip(),
            "owner": owner,
            "created_at": metadata.get_public_folder(folder_id)["created_at"],
        }), 201

    @app.route("/api/folders/<folder_id>/files", methods=["POST"])
    def add_file_to_public_folder(folder_id):
        data = request.get_json(silent=True)
        cid = data.get("cid") if isinstance(data, dict) else None
        if not isinstance(cid, str) or not cid.strip():
            return jsonify({"error": "A file CID is required."}), 400
        cid = cid.strip()
        folder = metadata.get_public_folder(folder_id)
        if folder is None:
            return jsonify({"error": "Public folder not found."}), 404
        file_info = metadata.get_file_info(cid)
        if file_info is None or file_info.get("space_id"):
            return jsonify({"error": "Public file not found."}), 404
        if not is_admin_authorized():
            wallet_address, error = require_wallet_owner(folder.get("owner"))
            if error:
                return error
            file_owner = wallet_owner_of_file(cid)
            if file_owner is None or file_owner.lower() != wallet_address.lower():
                return jsonify({"error": "You can only add your own registered files to your folders."}), 403
        if not metadata.add_file_to_public_folder(folder_id, cid):
            return jsonify({"error": "File is already in this folder."}), 409
        metadata.log_event("PUBLIC_FOLDER_FILE_ADD", cid, details="File added to a public folder")
        return jsonify({"folder_id": folder_id, "cid": cid}), 201

    @app.route("/api/folders/<folder_id>/files/<cid>", methods=["DELETE"])
    def remove_file_from_public_folder(folder_id, cid):
        folder = metadata.get_public_folder(folder_id)
        if folder is None:
            return jsonify({"error": "Public folder not found."}), 404
        _wallet_address, error = require_wallet_owner(folder.get("owner"))
        if error:
            return error
        if not metadata.remove_file_from_public_folder(folder_id, cid):
            return jsonify({"error": "Folder file not found."}), 404
        metadata.log_event("PUBLIC_FOLDER_FILE_REMOVE", cid, details="File removed from a public folder")
        return jsonify({"folder_id": folder_id, "cid": cid})

    @app.route("/api/folders/<folder_id>", methods=["DELETE"])
    def delete_public_folder(folder_id):
        folder = metadata.get_public_folder(folder_id)
        if folder is None:
            return jsonify({"error": "Public folder not found."}), 404
        _wallet_address, error = require_wallet_owner(folder.get("owner"))
        if error:
            return error
        if not metadata.delete_public_folder(folder_id):
            return jsonify({"error": "Public folder not found."}), 404
        metadata.log_event("PUBLIC_FOLDER_DELETE", details="Public folder deleted")
        return jsonify({
            "folder_id": folder_id,
            "message": "Folder deleted. Its files remain in the public library.",
        })

    @app.route("/api/check-hash", methods=["POST"])
    def check_file_hash():
        """Check whether an uploaded file's exact hash exists in public metadata."""
        if "file" not in request.files:
            return jsonify({"error": "No file part in request"}), 400

        file = request.files["file"]
        if not file.filename:
            return jsonify({"error": "No selected file"}), 400

        file_data = file.read()
        hashes = {
            algorithm.value: HashEngine(algorithm).hash_bytes(file_data)
            for algorithm in HashAlgorithm
        }
        matches = []
        for algorithm, hash_digest in hashes.items():
            matches.extend(metadata.find_files_by_hash(hash_digest, algorithm))

        metadata.log_event(
            "HASH_CHECK",
            filename=file.filename,
            details=(
                f"Exact database hash match found for {len(matches)} record(s)"
                if matches else "No exact database hash match found"
            ),
            status="success" if matches else "failure",
        )
        return jsonify({
            "matched": bool(matches),
            "filename": file.filename,
            "hashes": hashes,
            "matches": matches,
        })

    # ── File info ───────────────────────────────────────────────────

    @app.route("/api/file/<cid>", methods=["GET"])
    def get_file_info(cid):
        """Get file metadata by CID."""
        denied = private_file_response(cid)
        if denied:
            return denied
        info = metadata.get_file_info(cid)
        if info is None:
            return jsonify({"error": "File not found"}), 404
        # Remove the full manifest JSON for the info endpoint
        info.pop("manifest_json", None)
        return jsonify(info)

    # ── Download ────────────────────────────────────────────────────

    @app.route("/api/download/<cid>", methods=["GET"])
    def download_file(cid):
        """Download a file by CID."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        ipfs_fallback = False
        file_data = network.retrieve_file(manifest)
        if file_data is None:
            ipfs_client = app.extensions["dcas"]["ipfs_client"]
            ipfs_reference = manifest.get("ipfs")
            if (
                ipfs_client is None
                or not isinstance(ipfs_reference, dict)
                or not isinstance(ipfs_reference.get("cid"), str)
            ):
                return jsonify({"error": "Could not retrieve file from network"}), 500
            try:
                file_data = ipfs_client.retrieve_bytes(ipfs_reference["cid"])
                ipfs_fallback = True
            except IPFSStorageError as error:
                app.logger.exception("IPFS fallback retrieval failed.")
                return jsonify({"error": str(error)}), 502
        if manifest.get("storage_encrypted"):
            try:
                file_data = storage_encryptor.decrypt(file_data)
            except StorageEncryptionError:
                return jsonify({
                    "error": "Stored file could not be decrypted; check the storage key and data integrity."
                }), 500
        if ipfs_fallback:
            expected_cid = manifest.get("cid", {}).get("cid")
            if network.cid_generator.generate(file_data).cid_string != expected_cid:
                return jsonify({
                    "error": "Retrieved IPFS content does not match the DCAS manifest."
                }), 502

        metadata.log_event(
            "RETRIEVE",
            cid,
            manifest["filename"],
            "File downloaded from IPFS fallback" if ipfs_fallback else "File downloaded",
        )

        return download_response(file_data, manifest["filename"])

    # ── Verify full file ────────────────────────────────────────────

    @app.route("/api/verify/<cid>", methods=["POST"])
    def verify_file(cid):
        """Verify file integrity by recomputing the hash."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        result = verifier.verify_file_integrity(manifest)
        metadata.log_event(
            "VERIFY",
            cid,
            manifest["filename"],
            result.message,
            status="success" if result.passed else "failure",
        )
        return jsonify(result.to_dict())

    # ── Verify chunks ──────────────────────────────────────────────

    @app.route("/api/verify/<cid>/chunks", methods=["POST"])
    def verify_chunks(cid):
        """Verify each chunk individually."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        result = verifier.verify_chunks(manifest)
        metadata.log_event(
            "VERIFY_CHUNKS",
            cid,
            manifest["filename"],
            result.message,
            status="success" if result.passed else "failure",
        )
        return jsonify(result.to_dict())

    @app.route("/api/verify/<cid>/nodes/<node_id>", methods=["POST"])
    def challenge_node(cid, node_id):
        """Verify a pairing-PoR challenge for a node's assigned coded shard."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        data = request.get_json(silent=True)
        if data is None:
            data = {}
        if not isinstance(data, dict):
            return jsonify({"error": "Request body must be an object"}), 400
        sample_count = data.get("sample_count")
        if sample_count is not None and (
            not isinstance(sample_count, int)
            or isinstance(sample_count, bool)
            or sample_count < 2
            or sample_count > 64
        ):
            return jsonify({"error": "'sample_count' must be an integer from 2 to 64"}), 400

        try:
            result = verifier.prove_node_possession(
                node_id,
                manifest,
                sample_count=sample_count,
            )
        except ValueError as error:
            return jsonify({"error": str(error)}), 400
        metadata.log_event(
            "NODE_POR_CHALLENGE",
            cid,
            manifest["filename"],
            result.message,
            status="success" if result.passed else "failure",
            node_id=node_id,
        )
        return jsonify(result.to_dict())

    # ── Verify Merkle proof ─────────────────────────────────────────

    @app.route("/api/verify/<cid>/merkle/<int:chunk_index>", methods=["POST"])
    def verify_merkle(cid, chunk_index):
        """Verify a Merkle proof for a specific chunk."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        if chunk_index < 0 or chunk_index >= manifest["chunk_count"]:
            return jsonify({"error": f"Chunk index out of range (0-{manifest['chunk_count']-1})"}), 400

        result = verifier.verify_merkle_proof(manifest, chunk_index)
        metadata.log_event(
            "VERIFY_MERKLE",
            cid,
            manifest["filename"],
            result.message,
            status="success" if result.passed else "failure",
        )
        return jsonify(result.to_dict())

    # ── Full network audit ──────────────────────────────────────────

    @app.route("/api/verify/<cid>/audit", methods=["POST"])
    def audit_file(cid):
        """Perform a full network audit for a file."""
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        result = verifier.audit_network(manifest)
        metadata.log_event(
            "AUDIT",
            cid,
            manifest["filename"],
            result.message,
            status="success" if result.passed else "failure",
        )
        return jsonify(result.to_dict())

    # ── Network status ──────────────────────────────────────────────

    @app.route("/api/network/status", methods=["GET"])
    def network_status():
        """Get the current network status."""
        return jsonify(network.get_network_status())

    # ── Simulate node failure ───────────────────────────────────────

    @app.route("/api/network/fail/<node_id>", methods=["POST"])
    def fail_node(node_id):
        """Simulate a node failure (take offline)."""
        if not is_admin_authorized():
            return authorization_error()
        if not app.config["DCAS_ENABLE_CHAOS"]:
            return jsonify({"error": "Chaos/simulation routes are disabled."}), 403
        network.simulate_node_failure(node_id)
        metadata.log_event("NODE_FAILURE", node_id=node_id, details=f"Node {node_id} taken offline")
        return jsonify({"message": f"Node {node_id} is now offline."})

    @app.route("/api/network/recover/<node_id>", methods=["POST"])
    def recover_node(node_id):
        """Recover a failed node (bring online)."""
        if not is_admin_authorized():
            return authorization_error()
        if not app.config["DCAS_ENABLE_CHAOS"]:
            return jsonify({"error": "Chaos/simulation routes are disabled."}), 403
        network.simulate_node_recovery(node_id)
        metadata.log_event("NODE_RECOVERY", node_id=node_id, details=f"Node {node_id} brought online")
        return jsonify({"message": f"Node {node_id} is now online."})

    # ── Audit log ───────────────────────────────────────────────────

    @app.route("/api/events", methods=["GET"])
    @app.route("/api/audit-log", methods=["GET"])
    def get_audit_log():
        """View the audit log."""
        cid = request.args.get("cid")
        event_type = request.args.get("event_type")
        limit = request.args.get("limit", 50, type=int)
        logs = metadata.get_audit_log(cid=cid, event_type=event_type, limit=limit)
        public_cids = {
            file_info["cid"] for file_info in metadata.list_files()
        }
        logs = [
            entry
            for entry in logs
            if not entry.get("cid") or entry.get("cid") in public_cids
        ]
        stats = metadata.get_audit_stats()
        return jsonify({"logs": logs, "stats": stats})

    # ── Simulate corruption ─────────────────────────────────────────

    @app.route("/api/simulate/corrupt/<cid>/<int:chunk_index>", methods=["POST"])
    def corrupt_chunk(cid, chunk_index):
        """Simulate data corruption for testing."""
        if not is_admin_authorized():
            return authorization_error()
        if not app.config["DCAS_ENABLE_CHAOS"]:
            return jsonify({"error": "Chaos/simulation routes are disabled."}), 403
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404

        success = verifier.simulate_corruption(manifest, chunk_index)
        if success:
            metadata.log_event(
                "CORRUPTION_SIMULATED",
                cid,
                details=f"Chunk {chunk_index} corrupted for testing",
                status="warning",
            )
            return jsonify({"message": f"Chunk {chunk_index} has been corrupted on all nodes."})
        else:
            return jsonify({"error": "Could not corrupt chunk"}), 400

    # ── Delete file ─────────────────────────────────────────────────

    @app.route("/api/file/<cid>", methods=["DELETE"])
    def delete_file(cid):
        """Delete a file's metadata and chunks not shared by other files."""
        info = metadata.get_file_info(cid)
        if info is None:
            return jsonify({"error": "File not found"}), 404
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        _wallet_address, error = require_wallet_owner(wallet_owner_of_file(cid))
        if error:
            return error

        success = metadata.delete_file(cid)
        if not success:
            return jsonify({"error": "File not found"}), 404

        referenced_chunk_hashes = set()
        for stored_file in metadata.list_files(include_private=True):
            stored_manifest = metadata.get_manifest(stored_file["cid"])
            if stored_manifest is not None:
                referenced_chunk_hashes.update(
                    placement["chunk_hash"]
                    for placement in stored_manifest["placements"]
                )

        deleted_copies = network.delete_file_chunks(manifest, referenced_chunk_hashes)
        return jsonify({
            "message": f"File {cid} deleted.",
            "deleted_chunk_copies": deleted_copies,
        })

    # ── Search ──────────────────────────────────────────────────────

    @app.route("/api/search", methods=["GET"])
    def search_files():
        """Search files by name or CID."""
        query = request.args.get("q", "")
        if not query:
            return jsonify({"error": "Missing 'q' query parameter"}), 400
        results = [
            file
            for file in metadata.search_files(query)
            if not is_wallet_registration_pending(file["cid"])
        ]
        return jsonify({"results": results, "count": len(results)})

    # ── Optional Kubo/IPFS integration ──────────────────────────────

    @app.route("/api/ipfs/status", methods=["GET"])
    def ipfs_status():
        client = app.extensions["dcas"]["ipfs_client"]
        if client is None:
            return jsonify({"enabled": False})
        try:
            return jsonify(client.status())
        except IPFSStorageError as error:
            app.logger.exception("Could not read Kubo status.")
            return jsonify({"enabled": True, "error": str(error)}), 502

    @app.route("/api/verify/<cid>/ipfs", methods=["POST"])
    def verify_file_on_ipfs(cid):
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        ipfs_reference = manifest.get("ipfs")
        client = app.extensions["dcas"]["ipfs_client"]
        if client is None or not isinstance(ipfs_reference, dict):
            return jsonify({"error": "No IPFS copy is recorded for this DCAS manifest."}), 404
        ipfs_cid = ipfs_reference.get("cid")
        if not isinstance(ipfs_cid, str) or not ipfs_cid:
            return jsonify({"error": "The manifest contains an invalid IPFS CID."}), 500
        try:
            stored_data = client.retrieve_bytes(ipfs_cid)
        except IPFSStorageError as error:
            app.logger.exception("IPFS verification retrieval failed.")
            return jsonify({"error": str(error), "ipfs_cid": ipfs_cid}), 502
        if manifest.get("storage_encrypted"):
            try:
                file_data = storage_encryptor.decrypt(stored_data)
            except StorageEncryptionError:
                return jsonify({"error": "The IPFS envelope could not be decrypted."}), 500
        else:
            file_data = stored_data
        matches = (
            network.cid_generator.generate(file_data).cid_string
            == manifest["cid"]["cid"]
        )
        result = {
            "status": "verified" if matches else "mismatch",
            "matches": matches,
            "dcas_cid": manifest["cid"]["cid"],
            "ipfs_cid": ipfs_cid,
        }
        metadata.log_event(
            "VERIFY_IPFS",
            cid,
            manifest.get("filename"),
            "IPFS content matches the DCAS manifest" if matches else "IPFS content does not match the DCAS manifest",
            status="success" if matches else "failure",
        )
        return jsonify(result)

    @app.route("/api/ipfs/pin/<cid>", methods=["POST"])
    def pin_file_to_ipfs(cid):
        if not is_admin_authorized():
            return authorization_error()
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        if app.extensions["dcas"]["ipfs_client"] is None:
            return jsonify({"error": "Kubo is not configured."}), 503
        result, error = pin_manifest_to_ipfs(manifest)
        if error:
            return error
        return jsonify({"dcas_cid": cid, "ipfs": result})

    # ── Optional blockchain registry ────────────────────────────────

    @app.route("/api/blockchain/status", methods=["GET"])
    def blockchain_status():
        registry = app.extensions["dcas"]["blockchain_registry"]
        return jsonify(registry.status() if registry is not None else {"enabled": False})

    @app.route("/api/verify/<cid>/blockchain", methods=["POST"])
    def verify_file_on_blockchain(cid):
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        registry = app.extensions["dcas"]["blockchain_registry"]
        if registry is None:
            return jsonify({"error": "The blockchain registry is not configured."}), 503
        try:
            result = registry.verify_manifest(manifest)
        except BlockchainRegistryError as error:
            app.logger.exception("Blockchain verification failed.")
            return jsonify({"error": str(error)}), 503
        metadata.log_event(
            "VERIFY_BLOCKCHAIN",
            cid,
            manifest.get("filename"),
            f"On-chain status: {result['status']}",
            status="success" if result["matches"] else "failure",
        )
        return jsonify(result)

    @app.route("/api/blockchain/register/<cid>", methods=["POST"])
    def register_file_on_blockchain(cid):
        if not is_admin_authorized():
            return authorization_error()
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        registry = app.extensions["dcas"]["blockchain_registry"]
        if registry is None:
            return jsonify({"error": "The blockchain registry is not configured."}), 503
        if not registry.signer_available:
            return jsonify({"error": "The Admin blockchain signing key is not configured."}), 503
        try:
            result = registry.register_manifest(manifest)
        except BlockchainRegistrationConflict as error:
            return jsonify({"error": str(error)}), 409
        except BlockchainTransactionValidationError as error:
            return jsonify({"error": str(error)}), 400
        except BlockchainRegistryError as error:
            app.logger.exception("Admin blockchain registration failed.")
            return jsonify({"error": str(error)}), 503
        result["owner"] = result["registered_by"]
        result["tx_hash"] = result.get("transaction_hash")
        manifest["owner"] = result["registered_by"]
        manifest["blockchain"] = result
        if not metadata.update_manifest(manifest, owner=result.get("registered_by")):
            return jsonify({"error": "Registration succeeded, but manifest metadata could not be saved."}), 500
        metadata.log_event(
            "BLOCKCHAIN_REGISTER",
            cid,
            manifest.get("filename"),
            f"Public file registered by {result.get('registered_by', 'Admin')}",
        )
        return jsonify({"dcas_cid": cid, "blockchain": result})

    @app.route("/api/blockchain/confirm", methods=["POST"])
    def confirm_wallet_registration():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "A JSON request body is required."}), 400
        cid = data.get("dcas_cid")
        tx_hash = data.get("tx_hash")
        if not isinstance(cid, str) or not isinstance(tx_hash, str):
            return jsonify({"error": "'dcas_cid' and 'tx_hash' are required strings."}), 400
        denied = private_file_response(cid)
        if denied:
            return denied
        manifest = metadata.get_manifest(cid)
        if manifest is None:
            return jsonify({"error": "File not found"}), 404
        staged = manifest.get("wallet_registration")
        if not isinstance(staged, dict) or staged.get("status") != "pending":
            return jsonify({"error": "No pending wallet registration exists for this DCAS manifest."}), 409
        registry = app.extensions["dcas"]["blockchain_registry"]
        if registry is None:
            return jsonify({"error": "The blockchain registry is not configured."}), 503
        try:
            result = registry.confirm_user_registration(manifest, tx_hash)
        except BlockchainTransactionPending as error:
            return jsonify({"status": "pending", "error": str(error)}), 202
        except BlockchainTransactionValidationError as error:
            return jsonify({"error": str(error)}), 400
        except BlockchainRegistryError as error:
            app.logger.exception("Wallet registration confirmation failed.")
            return jsonify({"error": str(error)}), 503
        expected_wallet = staged.get("wallet_address")
        if (
            not isinstance(expected_wallet, str)
            or result["registered_by"].lower() != expected_wallet.lower()
        ):
            return jsonify({"error": "The transaction sender does not match the staged wallet."}), 400
        result["owner"] = result["registered_by"]
        result["tx_hash"] = tx_hash
        manifest["owner"] = result["registered_by"]
        manifest["blockchain"] = result
        manifest["wallet_registration"] = {
            "status": "confirmed",
            "wallet_address": result["registered_by"],
        }
        if not metadata.update_manifest(manifest, owner=result["registered_by"]):
            return jsonify({"error": "Registration was verified, but manifest metadata could not be saved."}), 500
        metadata.log_event(
            "BLOCKCHAIN_CONFIRM",
            cid,
            manifest.get("filename"),
            f"Wallet registration confirmed for {result['registered_by']}",
        )
        return jsonify({"dcas_cid": cid, "blockchain": result})

    return app
