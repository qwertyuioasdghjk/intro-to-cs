"""Compile and deploy DCASRegistry to an EVM chain."""

import argparse
import os
import sys
from pathlib import Path

from solcx import compile_source, install_solc, set_solc_version
from web3 import Account, Web3
from web3.exceptions import Web3Exception


def main(argv=None):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dcas.blockchain.registry import BlockchainRegistryError, validate_rpc_url

    parser = argparse.ArgumentParser(description="Deploy the DCAS registry contract")
    parser.add_argument("--rpc-url", default=os.environ.get(
        "DCAS_BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545"
    ))
    parser.add_argument("--chain-id", type=int, default=int(
        os.environ.get("DCAS_BLOCKCHAIN_CHAIN_ID", "31337")
    ))
    parser.add_argument("--private-key", default=os.environ.get(
        "DCAS_BLOCKCHAIN_PRIVATE_KEY", ""
    ))
    args = parser.parse_args(argv)
    if not args.private_key:
        parser.error("Set DCAS_BLOCKCHAIN_PRIVATE_KEY or pass --private-key.")
    try:
        rpc_url = validate_rpc_url(args.rpc_url)
        account = Account.from_key(args.private_key)
    except (BlockchainRegistryError, ValueError, TypeError) as error:
        parser.error(str(error))

    contract_path = Path(__file__).with_name("DCASRegistry.sol")
    source = contract_path.read_text(encoding="utf-8")
    try:
        try:
            set_solc_version("0.8.24")
        except Exception:
            install_solc("0.8.24")
            set_solc_version("0.8.24")
        compiled = compile_source(source, output_values=["abi", "bin"])
    except Exception as error:
        raise SystemExit(f"Could not compile DCASRegistry.sol: {error}") from error

    _, contract_data = next(iter(compiled.items()))
    web3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
    try:
        actual_chain_id = web3.eth.chain_id
        if actual_chain_id != args.chain_id:
            raise SystemExit(
                f"RPC chain ID {actual_chain_id} does not match configured ID {args.chain_id}."
            )
        contract = web3.eth.contract(
            abi=contract_data["abi"],
            bytecode=contract_data["bin"],
        )
        transaction = contract.constructor().build_transaction({
            "from": account.address,
            "nonce": web3.eth.get_transaction_count(account.address),
            "chainId": args.chain_id,
            "gas": 3_000_000,
            "gasPrice": web3.eth.gas_price,
        })
        signed = account.sign_transaction(transaction)
        tx_hash = web3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=180)
    except (Web3Exception, OSError, ValueError) as error:
        raise SystemExit(f"Could not deploy the contract: {error}") from error
    if int(receipt["status"]) != 1 or not receipt.get("contractAddress"):
        raise SystemExit("The contract deployment transaction failed.")
    print(f"Chain ID: {args.chain_id}")
    print(f"Contract address: {receipt['contractAddress']}")
    print(f"Deployment transaction: {Web3.to_hex(tx_hash)}")
    print(f"Set DCAS_BLOCKCHAIN_CONTRACT_ADDRESS to {receipt['contractAddress']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
