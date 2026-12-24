import json
from pathlib import Path

from web3 import Web3
from web3.exceptions import ContractLogicError

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEPLOYMENT_PATH = PROJECT_ROOT / "blockchain" / "deployment.json"

# Local Hardhat blockchain
RPC_URL = "http://127.0.0.1:8545"


def connect_blockchain():
    """Connect Python to the deployed evidence management contract."""

    if not DEPLOYMENT_PATH.exists():
        raise FileNotFoundError(
            f"Blockchain deployment file not found: {DEPLOYMENT_PATH}"
        )

    web3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 10}))

    if not web3.is_connected():
        raise ConnectionError(f"Could not connect to blockchain at {RPC_URL}")

    try:
        deployment = json.loads(DEPLOYMENT_PATH.read_text(encoding="utf-8"))
        contract_address = Web3.to_checksum_address(deployment["contract_address"])
        abi = deployment["abi"]

    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        raise RuntimeError(
            "Blockchain deployment file is invalid or incomplete."
        ) from error

    if not isinstance(abi, list) or not abi:
        raise RuntimeError("Contract ABI is missing or invalid.")

    contract_code = web3.eth.get_code(contract_address)

    if not contract_code:
        raise RuntimeError("No smart contract found at the deployment address.")

    contract = web3.eth.contract(address=contract_address, abi=abi)

    return web3, contract


def calculate_details_hash(details):
    """Convert activity details into a Keccak-256 hash."""

    if not isinstance(details, str):
        raise TypeError("Activity details must be a string.")

    if not details.strip():
        raise ValueError("Activity details cannot be empty.")

    return Web3.keccak(text=details)


def calculate_evidence_id(evidence_number):
    """Validate and convert an evidence number into a bytes32 identifier."""

    if not isinstance(evidence_number, str):
        raise TypeError("Evidence number must be a string.")

    evidence_number = evidence_number.strip()

    if not evidence_number:
        raise ValueError("Evidence number cannot be empty.")

    return Web3.keccak(text=evidence_number)


def validate_wallet_address(wallet_address):
    """Validate and checksum an Ethereum wallet address."""

    if not isinstance(wallet_address, str):
        raise TypeError("Wallet address must be a string.")

    if not Web3.is_address(wallet_address):
        raise ValueError("Invalid Ethereum wallet address.")

    return Web3.to_checksum_address(wallet_address)


def hash_to_bytes32(sha256_hash):
    """Validate and convert a SHA-256 hash into bytes32."""

    if not isinstance(sha256_hash, str):
        raise TypeError("SHA-256 hash must be a string.")

    if len(sha256_hash) != 64:
        raise ValueError("SHA-256 hash must contain exactly 64 characters.")

    try:
        return bytes.fromhex(sha256_hash)
    except ValueError:
        raise ValueError("SHA-256 hash must contain only hexadecimal characters.")


def get_development_account(web3):
    """Get the first unlocked Hardhat development account."""

    accounts = web3.eth.accounts

    if not accounts:
        raise RuntimeError("No unlocked Hardhat accounts available.")

    return accounts[0]


def register_evidence_on_blockchain(evidence_number, sha256_hash):
    """Register evidence on the blockchain."""

    web3, contract = connect_blockchain()

    account = get_development_account(web3)

    evidence_id = calculate_evidence_id(evidence_number)
    evidence_hash = hash_to_bytes32(sha256_hash)

    try:
        existing_record = contract.functions.getEvidence(evidence_id).call()

    except ContractLogicError as error:
        if "Evidence does not exist" not in str(error):
            raise

        existing_record = None

    if existing_record is not None:

        if existing_record[1] == evidence_hash:
            return {
                "transaction_hash": None,
                "block_number": None,
                "account": account,
                "already_registered": True,
            }

        raise ValueError(
            "This evidence number already exists on the blockchain "
            "with a different hash."
        )

    transaction_hash = contract.functions.registerEvidence(
        evidence_id, evidence_hash
    ).transact({"from": account})

    receipt = web3.eth.wait_for_transaction_receipt(transaction_hash)

    if receipt.status != 1:
        raise RuntimeError("Blockchain evidence registration failed.")

    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": receipt.blockNumber,
        "account": account,
        "already_registered": False,
    }


def verify_evidence_on_blockchain(evidence_number, sha256_hash):
    """Verify an evidence item's hash against its blockchain record."""

    web3, contract = connect_blockchain()

    evidence_id = calculate_evidence_id(evidence_number)
    evidence_hash = hash_to_bytes32(sha256_hash)

    return contract.functions.verifyEvidence(evidence_id, evidence_hash).call()


def get_blockchain_custody_history(evidence_number):
    """Retrieve the complete custody history of evidence from blockchain."""

    web3, contract = connect_blockchain()

    evidence_id = calculate_evidence_id(evidence_number)

    history = contract.functions.getEvidenceHistory(evidence_id).call()

    records = []

    for record in history:
        records.append(
            {
                "action":[
                    "REGISTERED",
                    "CUSTODY_TRANSFERRED",
                    "ACCESSED",
                    "ANALYZED"
                ] [record[0]],
                "actor": Web3.to_checksum_address(record[1]),
                "from": Web3.to_checksum_address(record[2]),
                "to": Web3.to_checksum_address(record[3]),
                "timestamp": record[4],
                "details_hash": record[5].hex(),
            }
        )

    return records


def record_access_on_blockchain(evidence_number, details):
    """Record an evidence access event on the blockchain."""

    web3, contract = connect_blockchain()

    account = get_development_account(web3)

    evidence_id = calculate_evidence_id(evidence_number)
    details_hash = calculate_details_hash(details)

    transaction_hash = contract.functions.recordAccess(
        evidence_id, details_hash
    ).transact({"from": account})

    receipt = web3.eth.wait_for_transaction_receipt(transaction_hash)

    if receipt.status != 1:
        raise RuntimeError("Blockchain access recording failed.")

    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": receipt.blockNumber,
        "account": account,
        "action": "ACCESSED",
    }


def record_analysis_on_blockchain(evidence_number, details):
    """Record a forensic analysis event on the blockchain."""

    web3, contract = connect_blockchain()

    account = get_development_account(web3)

    evidence_id = calculate_evidence_id(evidence_number)
    details_hash = calculate_details_hash(details)

    transaction_hash = contract.functions.recordAnalysis(
        evidence_id, details_hash
    ).transact({"from": account})

    receipt = web3.eth.wait_for_transaction_receipt(transaction_hash)

    if receipt.status != 1:
        raise RuntimeError("Blockchain analysis recording failed.")

    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": receipt.blockNumber,
        "account": account,
        "action": "ANALYZED",
    }


def transfer_custody_on_blockchain(
    evidence_number,
    current_custodian_wallet,
    new_custodian_wallet
):
    """Transfer evidence custody using the authenticated user's wallet."""

    web3, contract = connect_blockchain()

    account = validate_wallet_address(current_custodian_wallet)
    new_custodian = validate_wallet_address(new_custodian_wallet)
    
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
