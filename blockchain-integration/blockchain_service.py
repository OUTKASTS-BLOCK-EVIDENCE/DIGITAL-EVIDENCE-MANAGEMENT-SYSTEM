
import json
import hashlib
from pathlib import Path

from web3 import Web3
from web3.exceptions import ContractLogicError

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEPLOYMENT_PATH = PROJECT_ROOT / "blockchain" / "deployment.json"

# Local Hardhat blockchain
RPC_URL = "http://127.0.0.1:8545"


def connect_blockchain():
    """Connect Python to the local Hardhat blockchain."""

    if not DEPLOYMENT_PATH.exists():
        raise FileNotFoundError("Blockchain deployment file not found.")

    web3 = Web3(Web3.HTTPProvider(RPC_URL))

    if not web3.is_connected():
        raise ConnectionError("Could not connect to Hardhat blockchain.")

    deployment = json.loads(
        DEPLOYMENT_PATH.read_text(encoding="utf-8")
    )

    contract_address = Web3.to_checksum_address(
        deployment["contract_address"]
    )

    contract = web3.eth.contract(
        address=contract_address,
        abi=deployment["abi"]
    )

    if web3.eth.get_code(contract_address) in (b"", b"\x00"):
        raise RuntimeError("No smart contract found at deployment address.")

    return web3, contract


def calculate_details_hash(details):
    """Convert event details into a bytes32 hash."""

    return Web3.keccak(text=details)


def calculate_evidence_id(evidence_number):
    """Convert the evidence number into a bytes32 identifier."""

    return Web3.keccak(text=evidence_number)


def hash_to_bytes32(sha256_hash):
    """Convert a SHA-256 hexadecimal hash into bytes32."""

    return bytes.fromhex(sha256_hash)


def get_development_account(web3):
    """Get the first unlocked Hardhat development account."""

    accounts = web3.eth.accounts

    if not accounts:
        raise RuntimeError("No unlocked Hardhat accounts available.")

    return accounts[0]


def register_evidence_on_blockchain(evidence_number, sha256_hash):
    """Register evidence while safely handling existing records."""

    web3, contract = connect_blockchain()

    account = get_development_account(web3)

    evidence_id = calculate_evidence_id(evidence_number)
    evidence_hash = hash_to_bytes32(sha256_hash)

    # Check whether the evidence already exists.
    try:
        existing_record = contract.functions.getEvidence(
            evidence_id
        ).call()

        # Evidence exists: check whether its hash matches.
        if existing_record[1] == evidence_hash:
            return {
                "transaction_hash": None,
                "block_number": None,
                "account": account,
                "already_registered": True
            }

        raise ValueError(
            "This evidence number already exists on the blockchain "
            "with a different hash."
        )

    except ContractLogicError as error:
        if "Evidence does not exist" not in str(error):
            raise

    # Evidence does not exist: register it.
    transaction_hash = contract.functions.registerEvidence(
        evidence_id,
        evidence_hash
    ).transact({
        "from": account
    })

    receipt = web3.eth.wait_for_transaction_receipt(
        transaction_hash
    )

    if receipt.status != 1:
        raise RuntimeError("Blockchain evidence registration failed.")

    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": receipt.blockNumber,
        "account": account,
        "already_registered": False
    }
    



def transfer_custody_on_blockchain(
    evidence_number,
    current_custodian_wallet,
    new_custodian_wallet
):
    """Transfer evidence custody using the authenticated user's wallet."""

    web3, contract = connect_blockchain()

    account = Web3.to_checksum_address(current_custodian_wallet)
    new_custodian = Web3.to_checksum_address(new_custodian_wallet)

    evidence_id = calculate_evidence_id(evidence_number)

    # Confirm that the evidence exists.
    evidence = contract.functions.getEvidence(evidence_id).call()

    current_custodian = Web3.to_checksum_address(evidence[3])

    # Confirm that the sender is the current custodian.
    if account.lower() != current_custodian.lower():
        raise PermissionError(
            "The transaction sender is not the current evidence custodian."
        )

    # Confirm that both wallets are authorized.
    if not contract.functions.authorizedUsers(account).call():
        raise PermissionError(
            "The current custodian wallet is not authorized."
        )

    if not contract.functions.authorizedUsers(new_custodian).call():
        raise PermissionError(
            "The receiving wallet is not authorized."
        )

    if account.lower() == new_custodian.lower():
        raise ValueError(
            "The new custodian must differ from the current custodian."
        )

    # Submit the custody transfer.
    transaction_hash = contract.functions.transferCustody(
        evidence_id,
        new_custodian
    ).transact({"from": account})

    receipt = web3.eth.wait_for_transaction_receipt(transaction_hash)

    if receipt.status != 1:
        raise RuntimeError("Blockchain custody transfer failed.")

    # Verify the new custodian.
    updated_evidence = contract.functions.getEvidence(evidence_id).call()
    updated_custodian = Web3.to_checksum_address(updated_evidence[3])

    if updated_custodian.lower() != new_custodian.lower():
        raise RuntimeError("Custody transfer confirmation failed.")

    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": receipt.blockNumber,
        "from": current_custodian,
        "to": updated_custodian
    }
