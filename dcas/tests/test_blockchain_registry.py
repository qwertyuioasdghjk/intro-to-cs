import unittest
from unittest.mock import MagicMock

from web3 import Web3
from web3.exceptions import TransactionNotFound

from dcas.blockchain.registry import (
    BlockchainRegistry,
    BlockchainRegistryError,
    BlockchainTransactionPending,
    BlockchainTransactionValidationError,
    validate_rpc_url,
)


class TestBlockchainRegistry(unittest.TestCase):
    def test_remote_plain_http_rpc_is_rejected(self):
        with self.assertRaisesRegex(BlockchainRegistryError, "HTTPS remotely"):
            validate_rpc_url("http://192.0.2.10:8545")
        self.assertEqual(validate_rpc_url("https://rpc.example.test"), "https://rpc.example.test")
        self.assertEqual(validate_rpc_url("http://127.0.0.1:8545"), "http://127.0.0.1:8545")

    def make_confirmation_registry(self):
        registry = object.__new__(BlockchainRegistry)
        registry.contract_address = Web3.to_checksum_address("0x" + "56" * 20)
        registry.chain_id = 31337
        registry.web3 = MagicMock()
        registry.contract = MagicMock()
        registry._manifest_values = MagicMock(return_value=(b"f" * 32, b"h" * 32, b"m" * 32))
        registry._metadata_cid = MagicMock(return_value="bafy-metadata")
        owner = Web3.to_checksum_address("0x" + "12" * 20)
        registry.web3.eth.get_transaction.return_value = {
            "to": registry.contract_address,
            "chainId": 31337,
            "from": owner,
        }
        registry.web3.eth.get_transaction_receipt.return_value = {
            "status": 1,
            "blockNumber": 7,
            "logs": [{"address": registry.contract_address}],
        }
        args = {
            "fileId": b"f" * 32,
            "contentHash": b"h" * 32,
            "recordedMerkleRoot": b"m" * 32,
            "registeredBy": owner,
            "registeredAt": 100,
            "metadataCid": "bafy-metadata",
        }
        registry.contract.events.FileRegistered.return_value.process_log.return_value = {
            "args": args,
        }
        registry._read_record_by_id = MagicMock(return_value={
            "exists": True,
            "content_hash": b"h" * 32,
            "merkle_root": b"m" * 32,
            "owner": owner,
            "registered_at": 100,
            "metadata_cid": "bafy-metadata",
        })
        return registry, owner

    def test_confirmation_requires_matching_event_and_current_record(self):
        registry, owner = self.make_confirmation_registry()
        result = registry.confirm_user_registration(
            {"cid": {"cid": "dcas-cid"}},
            "0x" + "ab" * 32,
        )
        self.assertEqual(result["registered_by"], owner)
        self.assertEqual(result["block_number"], 7)
        self.assertTrue(result["registered"])

    def test_confirmation_rejects_an_event_that_does_not_match_manifest(self):
        registry, _owner = self.make_confirmation_registry()
        registry.contract.events.FileRegistered.return_value.process_log.return_value["args"][
            "contentHash"
        ] = b"x" * 32
        with self.assertRaises(BlockchainTransactionValidationError):
            registry.confirm_user_registration(
                {"cid": {"cid": "dcas-cid"}},
                "0x" + "ab" * 32,
            )

    def test_unmined_wallet_transaction_remains_pending(self):
        registry, _owner = self.make_confirmation_registry()
        registry.web3.eth.get_transaction.side_effect = TransactionNotFound("not mined")
        with self.assertRaises(BlockchainTransactionPending):
            registry.confirm_user_registration(
                {"cid": {"cid": "dcas-cid"}},
                "0x" + "ab" * 32,
            )
