"""EVM registry client for public DCAS manifests."""

import ipaddress
import os
import re
from urllib.parse import urlsplit

from requests.exceptions import RequestException
from web3 import Account, Web3
from web3.exceptions import TransactionNotFound, Web3Exception


class BlockchainRegistryError(RuntimeError):
    """Raised when the configured EVM registry cannot be used."""


class BlockchainRegistrationConflict(BlockchainRegistryError):
    """Raised when a CID is already owned by a different wallet."""


class BlockchainTransactionPending(BlockchainRegistryError):
    """Raised when a wallet transaction has not been mined yet."""


class BlockchainTransactionValidationError(BlockchainRegistryError):
    """Raised when a submitted transaction does not match a staged manifest."""


def validate_rpc_url(rpc_url: str) -> str:
    parsed = urlsplit(rpc_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BlockchainRegistryError("The blockchain RPC URL must use HTTP or HTTPS.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise BlockchainRegistryError("The blockchain RPC URL contains unsupported components.")
    if parsed.scheme == "http":
        try:
            is_loopback = parsed.hostname.lower() == "localhost" or ipaddress.ip_address(
                parsed.hostname
            ).is_loopback
        except ValueError:
            is_loopback = False
        if not is_loopback:
            raise BlockchainRegistryError(
                "HTTP blockchain RPC is allowed only for loopback addresses; use HTTPS remotely."
            )
    return rpc_url.rstrip("/")


class BlockchainRegistry:
    ABI = [
        {
            "inputs": [
                {"internalType": "bytes32", "name": "fileId", "type": "bytes32"},
                {"internalType": "bytes32", "name": "contentHash", "type": "bytes32"},
                {"internalType": "bytes32", "name": "merkleRoot", "type": "bytes32"},
                {"internalType": "string", "name": "metadataCid", "type": "string"},
            ],
            "name": "registerFile",
            "outputs": [],
            "stateMutability": "nonpayable",
            "type": "function",
        },
        {
            "inputs": [
                {"internalType": "bytes32", "name": "fileId", "type": "bytes32"},
                {"internalType": "bytes32", "name": "expectedMerkleRoot", "type": "bytes32"},
            ],
            "name": "getFileRecord",
            "outputs": [
                {"internalType": "bool", "name": "exists", "type": "bool"},
                {"internalType": "bytes32", "name": "contentHash", "type": "bytes32"},
                {"internalType": "bytes32", "name": "merkleRoot", "type": "bytes32"},
                {"internalType": "address", "name": "registeredBy", "type": "address"},
                {"internalType": "uint256", "name": "registeredAt", "type": "uint256"},
            ],
            "stateMutability": "view",
            "type": "function",
        },
        {
            "inputs": [{"internalType": "bytes32", "name": "fileId", "type": "bytes32"}],
            "name": "getFileRecordById",
            "outputs": [
                {"internalType": "bool", "name": "exists", "type": "bool"},
                {"internalType": "bytes32", "name": "contentHash", "type": "bytes32"},
                {"internalType": "bytes32", "name": "merkleRoot", "type": "bytes32"},
                {"internalType": "address", "name": "owner", "type": "address"},
                {"internalType": "uint256", "name": "registeredAt", "type": "uint256"},
                {"internalType": "string", "name": "metadataCid", "type": "string"},
            ],
            "stateMutability": "view",
            "type": "function",
        },
        {
            "inputs": [{"internalType": "bytes32", "name": "fileId", "type": "bytes32"}],
            "name": "owners",
            "outputs": [{"internalType": "address", "name": "", "type": "address"}],
            "stateMutability": "view",
            "type": "function",
        },
        {
            "inputs": [],
            "name": "registrar",
            "outputs": [{"internalType": "address", "name": "", "type": "address"}],
            "stateMutability": "view",
            "type": "function",
        },
        {
            "anonymous": False,
            "inputs": [
                {"indexed": True, "internalType": "bytes32", "name": "fileId", "type": "bytes32"},
                {"indexed": False, "internalType": "bytes32", "name": "contentHash", "type": "bytes32"},
                {"indexed": False, "internalType": "bytes32", "name": "recordedMerkleRoot", "type": "bytes32"},
                {"indexed": True, "internalType": "address", "name": "registeredBy", "type": "address"},
                {"indexed": False, "internalType": "uint256", "name": "registeredAt", "type": "uint256"},
                {"indexed": False, "internalType": "string", "name": "metadataCid", "type": "string"},
            ],
            "name": "FileRegistered",
            "type": "event",
        },
    ]

    def __init__(
        self,
        rpc_url: str,
        contract_address: str,
        chain_id: int,
        private_key: str | None = None,
    ):
        self.rpc_url = validate_rpc_url(rpc_url)
        if not Web3.is_address(contract_address):
            raise BlockchainRegistryError("The registry contract address is invalid.")
        if not isinstance(chain_id, int) or isinstance(chain_id, bool) or chain_id <= 0:
            raise BlockchainRegistryError("The blockchain chain ID must be a positive integer.")
        self.contract_address = Web3.to_checksum_address(contract_address)
        self.chain_id = chain_id
        self.web3 = Web3(Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 20}))
        self.contract = self.web3.eth.contract(
            address=self.contract_address,
            abi=self.ABI,
        )
        try:
            self.account = Account.from_key(private_key) if private_key else None
        except (ValueError, TypeError) as error:
            raise BlockchainRegistryError("The server blockchain private key is invalid.") from error

    @classmethod
    def from_env(cls):
        rpc_url = os.environ.get("DCAS_BLOCKCHAIN_RPC_URL", "").strip()
        contract_address = os.environ.get("DCAS_BLOCKCHAIN_CONTRACT_ADDRESS", "").strip()
        private_key = os.environ.get("DCAS_BLOCKCHAIN_PRIVATE_KEY", "").strip() or None
        if not rpc_url and not contract_address and private_key is None:
            return None
        if not rpc_url or not contract_address:
            raise BlockchainRegistryError(
                "Set both DCAS_BLOCKCHAIN_RPC_URL and DCAS_BLOCKCHAIN_CONTRACT_ADDRESS."
            )
        raw_chain_id = os.environ.get("DCAS_BLOCKCHAIN_CHAIN_ID", "31337").strip()
        try:
            chain_id = int(raw_chain_id)
        except ValueError as error:
            raise BlockchainRegistryError("DCAS_BLOCKCHAIN_CHAIN_ID must be an integer.") from error
        return cls(rpc_url, contract_address, chain_id, private_key)

    @property
    def signer_available(self) -> bool:
        return self.account is not None

    def status(self) -> dict:
        return {
            "enabled": True,
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
            "signer_available": self.signer_available,
        }

    @staticmethod
    def _bytes32(value, label: str) -> bytes:
        if isinstance(value, bytes):
            result = value
        elif isinstance(value, str):
            try:
                result = bytes.fromhex(value.removeprefix("0x"))
            except ValueError as error:
                raise BlockchainRegistryError(f"The manifest {label} is not valid hexadecimal.") from error
        else:
            raise BlockchainRegistryError(f"The manifest {label} is invalid.")
        if len(result) != 32:
            raise BlockchainRegistryError(f"The manifest {label} must be 32 bytes.")
        return result

    def _manifest_values(self, manifest: dict) -> tuple[bytes, bytes, bytes]:
        try:
            cid = manifest["cid"]["cid"]
            content_hash = self._bytes32(manifest["cid"]["hash_digest"], "content hash")
            merkle_root = self._bytes32(manifest["merkle_root"], "Merkle root")
        except (KeyError, TypeError) as error:
            raise BlockchainRegistryError("The file manifest is missing registry fields.") from error
        if not isinstance(cid, str) or not cid:
            raise BlockchainRegistryError("The manifest DCAS CID is invalid.")
        return self.web3.keccak(text=cid), content_hash, merkle_root

    @staticmethod
    def _metadata_cid(manifest: dict) -> str:
        ipfs = manifest.get("ipfs")
        if not isinstance(ipfs, dict):
            return ""
        cid = ipfs.get("cid", "")
        return cid if isinstance(cid, str) else ""

    def _read_record_by_id(self, file_id: bytes) -> dict:
        try:
            exists, content_hash, merkle_root, owner, registered_at, metadata_cid = (
                self.contract.functions.getFileRecordById(file_id).call()
            )
        except (Web3Exception, RequestException, OSError, ValueError) as error:
            raise BlockchainRegistryError(
                "Could not read the file record from the configured blockchain RPC."
            ) from error
        return {
            "exists": exists,
            "content_hash": bytes(content_hash),
            "merkle_root": bytes(merkle_root),
            "owner": owner,
            "registered_at": registered_at,
            "metadata_cid": metadata_cid,
        }

    def check_cid_owner(self, cid: str, owner: str) -> None:
        if not isinstance(cid, str) or not cid or not Web3.is_address(owner):
            raise BlockchainRegistryError("A valid DCAS CID and wallet address are required.")
        record = self._read_record_by_id(self.web3.keccak(text=cid))
        if record["exists"] and record["owner"].lower() != owner.lower():
            raise BlockchainRegistrationConflict(
                "This CID is already registered by a different wallet."
            )

    def prepare_user_registration(self, manifest: dict, wallet_address: str) -> dict:
        if not Web3.is_address(wallet_address):
            raise BlockchainRegistryError("The wallet address is invalid.")
        file_id, content_hash, merkle_root = self._manifest_values(manifest)
        metadata_cid = self._metadata_cid(manifest)
        owner = Web3.to_checksum_address(wallet_address)
        record = self._read_record_by_id(file_id)
        if record["exists"]:
            if record["content_hash"] != content_hash:
                raise BlockchainRegistrationConflict(
                    "The on-chain file record conflicts with this manifest."
                )
            if record["owner"].lower() != owner.lower():
                raise BlockchainRegistrationConflict(
                    "This CID is already registered by a different wallet."
                )
        function = self.contract.functions.registerFile(
            file_id,
            content_hash,
            merkle_root,
            metadata_cid,
        )
        return {
            "dcas_cid": manifest["cid"]["cid"],
            "ipfs_cid": metadata_cid or None,
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
            "from": owner,
            "abi": [self.ABI[0]],
            "args": {
                "file_id": "0x" + file_id.hex(),
                "content_hash": "0x" + content_hash.hex(),
                "merkle_root": "0x" + merkle_root.hex(),
                "metadata_cid": metadata_cid,
            },
            "data": function._encode_transaction_data(),
        }

    def _send_registration(self, manifest: dict) -> dict:
        if self.account is None:
            raise BlockchainRegistryError(
                "The server signing key is not configured for Admin-relayed registration."
            )
        file_id, content_hash, merkle_root = self._manifest_values(manifest)
        metadata_cid = self._metadata_cid(manifest)
        current = self._read_record_by_id(file_id)
        if current["exists"]:
            if current["content_hash"] != content_hash:
                raise BlockchainRegistrationConflict(
                    "The on-chain file record conflicts with this manifest."
                )
            if current["owner"].lower() != self.account.address.lower():
                raise BlockchainRegistrationConflict(
                    "This CID is already registered by a different wallet."
                )
            if current["merkle_root"] == merkle_root and current["metadata_cid"] == metadata_cid:
                return {
                    "registered": True,
                    "already_registered": True,
                    "transaction_hash": None,
                    "registered_by": current["owner"],
                    "registered_at": current["registered_at"],
                    "chain_id": self.chain_id,
                    "contract_address": self.contract_address,
                }

        function = self.contract.functions.registerFile(
            file_id,
            content_hash,
            merkle_root,
            metadata_cid,
        )
        try:
            transaction = function.build_transaction({
                "from": self.account.address,
                "nonce": self.web3.eth.get_transaction_count(self.account.address),
                "chainId": self.chain_id,
                "gas": function.estimate_gas({"from": self.account.address}),
                "gasPrice": self.web3.eth.gas_price,
            })
            signed = self.account.sign_transaction(transaction)
            tx_hash = self.web3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        except (Web3Exception, RequestException, OSError, ValueError) as error:
            raise BlockchainRegistryError("Could not register the file on the blockchain.") from error
        if int(receipt["status"]) != 1:
            raise BlockchainRegistryError("The blockchain registration transaction reverted.")
        record = self._read_record_by_id(file_id)
        if (
            not record["exists"]
            or record["owner"].lower() != self.account.address.lower()
            or record["content_hash"] != content_hash
            or record["merkle_root"] != merkle_root
            or record["metadata_cid"] != metadata_cid
        ):
            raise BlockchainRegistryError(
                "The mined registration does not match the file manifest."
            )
        return {
            "registered": True,
            "already_registered": False,
            "transaction_hash": Web3.to_hex(tx_hash),
            "block_number": receipt["blockNumber"],
            "registered_by": record["owner"],
            "registered_at": record["registered_at"],
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
        }

    def register_manifest(self, manifest: dict) -> dict:
        return self._send_registration(manifest)

    def confirm_user_registration(self, manifest: dict, tx_hash: str) -> dict:
        if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
            raise BlockchainTransactionValidationError("The transaction hash is invalid.")
        try:
            transaction = self.web3.eth.get_transaction(tx_hash)
            receipt = self.web3.eth.get_transaction_receipt(tx_hash)
        except TransactionNotFound as error:
            raise BlockchainTransactionPending(
                "The wallet transaction has not been mined yet."
            ) from error
        except (Web3Exception, RequestException, OSError, ValueError) as error:
            raise BlockchainRegistryError(
                "Could not retrieve the wallet transaction from the configured RPC."
            ) from error
        if int(receipt["status"]) != 1:
            raise BlockchainTransactionValidationError("The wallet transaction was reverted.")
        if str(transaction.get("to") or "").lower() != self.contract_address.lower():
            raise BlockchainTransactionValidationError(
                "The transaction was not sent to the configured registry contract."
            )
        transaction_chain_id = transaction.get("chainId")
        if transaction_chain_id is not None and int(transaction_chain_id) != self.chain_id:
            raise BlockchainTransactionValidationError(
                "The wallet transaction was sent on the wrong chain."
            )

        file_id, content_hash, merkle_root = self._manifest_values(manifest)
        metadata_cid = self._metadata_cid(manifest)
        transaction_owner = Web3.to_checksum_address(transaction["from"])
        event_decoder = self.contract.events.FileRegistered()
        matching_events = []
        for log in receipt["logs"]:
            if str(log["address"]).lower() != self.contract_address.lower():
                continue
            try:
                decoded = event_decoder.process_log(log)
            except (Web3Exception, ValueError):
                continue
            if bytes(decoded["args"]["fileId"]) == file_id:
                matching_events.append(decoded["args"])
        if len(matching_events) != 1:
            raise BlockchainTransactionValidationError(
                "The transaction did not emit exactly one matching file registration."
            )
        event = matching_events[0]
        if (
            Web3.to_checksum_address(event["registeredBy"]) != transaction_owner
            or bytes(event["contentHash"]) != content_hash
            or bytes(event["recordedMerkleRoot"]) != merkle_root
            or event["metadataCid"] != metadata_cid
        ):
            raise BlockchainTransactionValidationError(
                "The on-chain registration event does not match the file manifest."
            )
        record = self._read_record_by_id(file_id)
        if (
            not record["exists"]
            or record["owner"].lower() != transaction_owner.lower()
            or record["content_hash"] != content_hash
            or record["merkle_root"] != merkle_root
            or record["metadata_cid"] != metadata_cid
        ):
            raise BlockchainTransactionValidationError(
                "The current on-chain file record does not match the submitted transaction."
            )
        return {
            "registered": True,
            "transaction_hash": tx_hash,
            "block_number": receipt["blockNumber"],
            "registered_by": transaction_owner,
            "registered_at": event["registeredAt"],
            "metadata_cid": metadata_cid,
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
        }

    def verify_manifest(self, manifest: dict) -> dict:
        file_id, content_hash, merkle_root = self._manifest_values(manifest)
        record = self._read_record_by_id(file_id)
        matches = (
            record["exists"]
            and record["content_hash"] == content_hash
            and record["merkle_root"] == merkle_root
        )
        return {
            "status": "verified" if matches else "mismatch",
            "matches": bool(matches),
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
            "on_chain_content_hash": record["content_hash"].hex() if record["exists"] else None,
            "on_chain_merkle_root": record["merkle_root"].hex() if record["exists"] else None,
            "registered_by": record["owner"] if record["exists"] else None,
            "registered_at": record["registered_at"] if record["exists"] else None,
        }
