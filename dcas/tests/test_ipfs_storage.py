import unittest
from unittest.mock import MagicMock

from dcas.storage.ipfs import IPFSClient, IPFSStorageError


class TestIPFSClient(unittest.TestCase):
    def test_only_loopback_kubo_rpc_urls_are_accepted(self):
        for url in (
            "https://127.0.0.1:5001",
            "http://192.0.2.10:5001",
            "http://localhost:5001/api/v0",
        ):
            with self.subTest(url=url), self.assertRaises(IPFSStorageError):
                IPFSClient(url)

    def test_add_pins_encrypted_envelope_and_returns_ipfs_cid(self):
        session = MagicMock()
        add_response = MagicMock()
        add_response.json.return_value = {"Hash": "bafy-envelope", "Size": "42"}
        pin_response = MagicMock()
        pin_response.json.return_value = {"Pins": ["bafy-envelope"]}
        session.post.side_effect = [add_response, pin_response]

        result = IPFSClient("http://127.0.0.1:5001", session=session).add_bytes(
            b"encrypted envelope",
            filename="payload.bin",
        )

        self.assertEqual(result, {"cid": "bafy-envelope", "size": 42})
        self.assertEqual(session.post.call_count, 2)
        add_call = session.post.call_args_list[0]
        self.assertEqual(add_call.args[0], "http://127.0.0.1:5001/api/v0/add")
        self.assertEqual(add_call.kwargs["files"]["file"][1], b"encrypted envelope")
        self.assertEqual(session.post.call_args_list[1].args[0], "http://127.0.0.1:5001/api/v0/pin/add")
