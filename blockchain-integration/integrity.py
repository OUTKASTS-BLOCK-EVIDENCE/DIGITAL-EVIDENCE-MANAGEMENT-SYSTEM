import sqlite3
import hashlib
import hmac
from pathlib import Path

from backend.auth import has_permission
from backend.audit import record_audit_event
from backend.custody import calculate_event_hash, GENESIS_HASH

from backend.blockchain_service import (
    connect_blockchain,
    calculate_evidence_id,
    hash_to_bytes32
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"
def verify_custody_chain(evidence_id):
    """Verify the cryptographic custody-event chain for evidence."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        events = connection.execute("""
            SELECT
                evidence_id,
                user_id,
                action,
                event_time,
                details,
                evidence_hash,
                previous_hash,
                event_hash
            FROM custody_events
            WHERE evidence_id = ?
            ORDER BY id
        """, (evidence_id,)).fetchall()

    finally:
        connection.close()

    if not events:
        return {
            "valid": False,
            "event_count": 0,
            "message": "No custody events found."
        }

    previous_hash = GENESIS_HASH

    for event in events:

        event_data = {
            "evidence_id": event["evidence_id"],
            "user_id": event["user_id"],
            "action": event["action"],
            "event_time": event["event_time"],
            "description": event["details"],
            "evidence_hash": event["evidence_hash"],
            "previous_hash": event["previous_hash"]
        }

        calculated_hash = calculate_event_hash(event_data)

        if event["previous_hash"] != previous_hash:
            return {
                "valid": False,
                "event_count": len(events),
                "message": "Previous hash link is invalid."
            }

        if calculated_hash != event["event_hash"]:
            return {
                "valid": False,
                "event_count": len(events),
                "message": "Custody event hash is invalid."
            }

        previous_hash = event["event_hash"]

    return {
        "valid": True,
        "event_count": len(events),
        "message": "Custody chain verified successfully."
    }


def verify_blockchain_evidence(evidence_number, original_hash):
    """Compare the registered evidence hash with the blockchain record."""
    

    try:
        web3, contract = connect_blockchain()

        evidence_id = calculate_evidence_id(evidence_number)

        blockchain_record = contract.functions.getEvidence(
            evidence_id
        ).call()

        blockchain_hash = blockchain_record[1]

        expected_hash = hash_to_bytes32(original_hash)

        hashes_match = hmac.compare_digest(
            bytes(blockchain_hash),
            expected_hash
        )

        return {
            "valid": hashes_match,
            "message": (
                "Blockchain evidence hash matches."
                if hashes_match
                else "Blockchain evidence hash does not match."
            )
        }

    except Exception as error:
        return {
            "valid": False,
            "message": f"Blockchain verification error: {error}"
        }


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_evidence(evidence_number, authenticated_user):
    """Verify file integrity, blockchain integrity and custody history."""

    if authenticated_user is None:
        raise PermissionError("Authentication required.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user_record = connection.execute("""
            SELECT id, username, full_name, role
            FROM users
            WHERE id = ? AND username = ? AND is_active = 1
        """, (
            authenticated_user.get("id"),
            authenticated_user.get("username")
        )).fetchone()

        if user_record is None:
            raise PermissionError("User is inactive or does not exist.")

        current_user = {
            "id": user_record[0],
            "username": user_record[1],
            "full_name": user_record[2],
            "role": user_record[3]
        }

        if not has_permission(current_user, "verify_integrity"):
            raise PermissionError(
                f"{current_user['role']} is not authorized "
                "to verify evidence integrity."
            )

        record = connection.execute("""
            SELECT id, filepath, SHA_256
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

    finally:
        connection.close()

    evidence_id = record[0] if record else None

    def log_verification(outcome, details):
        record_audit_event(
            username=current_user["username"],
            action="INTEGRITY_VERIFICATION",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            details=details,
            outcome=outcome
        )

    if record is None:
        print("Evidence record not found.")

        log_verification("FAILURE", "Evidence record not found.")

        return {
            "evidence_number": evidence_number,
            "overall_valid": False,
            "message": "Evidence record not found."
        }

    _, stored_path, original_hash = record

    # CHECK 1: Verify the physical evidence file.
    project_root = PROJECT_ROOT.resolve()
    file_path = (project_root / stored_path).resolve()

    if not file_path.is_relative_to(project_root):
        file_check = False
        file_message = "Invalid evidence file path."

    elif not file_path.is_file():
        file_check = False
        file_message = "Evidence file is missing."

    else:
        current_hash = calculate_sha256(file_path)

        file_check = hmac.compare_digest(
            current_hash,
            original_hash
        )

        file_message = (
            "File hash matches the registered hash."
            if file_check
            else "File hash mismatch. Evidence may have been modified."
        )

    # CHECK 2: Verify the blockchain record.
    blockchain_result = verify_blockchain_evidence(
        evidence_number,
        original_hash
    )

    blockchain_check = blockchain_result["valid"]
    blockchain_message = blockchain_result["message"]

    # CHECK 3: Verify the cryptographic custody chain.
    custody_result = verify_custody_chain(evidence_id)

    custody_check = custody_result["valid"]
    custody_message = custody_result["message"]

    # All three checks must pass.
    overall_valid = (
        file_check
        and blockchain_check
        and custody_check
    )

    results = {
        "evidence_number": evidence_number,
        "file_integrity": {
            "valid": file_check,
            "message": file_message
        },
        "blockchain_integrity": {
            "valid": blockchain_check,
            "message": blockchain_message
        },
        "custody_chain": {
            "valid": custody_check,
            "event_count": custody_result["event_count"],
            "message": custody_message
        },
        "overall_valid": overall_valid
    }

    print("\n========== EVIDENCE INTEGRITY REPORT ==========")
    print(f"Evidence: {evidence_number}")

    print("\n1. FILE INTEGRITY")
    print(f"Result: {file_message}")

    print("\n2. BLOCKCHAIN VERIFICATION")
    print(f"Result: {blockchain_message}")

    print("\n3. CUSTODY CHAIN VERIFICATION")
    print(f"Result: {custody_message}")
    print(f"Custody events: {custody_result['event_count']}")

    print("\n===============================================")
    print(
        "FINAL RESULT: "
        + ("VERIFIED" if overall_valid else "WARNING - VERIFICATION FAILED")
    )
    print("===============================================\n")

    audit_details = (
        f"File integrity: {file_message}; "
        f"Blockchain integrity: {blockchain_message}; "
        f"Custody chain: {custody_message}; "
        f"Overall valid: {overall_valid}"
    )

    log_verification(
        "SUCCESS" if overall_valid else "FAILURE",
        audit_details
    )

    return results


    def log_verification(outcome, details):
        record_audit_event(
            username=current_user["username"],
            action="INTEGRITY_VERIFICATION",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            details=details,
            outcome=outcome
        )

    if record is None:
        print("Evidence record not found.")

        log_verification(
            "FAILURE",
            "Evidence record not found."
        )

        return False

    _, stored_path, original_hash = record

    # Resolve the evidence file's location.
    project_root = PROJECT_ROOT.resolve()
    file_path = (project_root / stored_path).resolve()

    # Ensure the path stays inside our project directory.
    if not file_path.is_relative_to(project_root):
        print("Invalid evidence file path.")

        log_verification(
            "FAILURE",
            "Invalid evidence file path."
        )

        return False

    if not file_path.is_file():
        print("Evidence file is missing.")

        log_verification(
            "FAILURE",
            "Evidence file is missing."
        )

        return False

    # Calculate the hash of the current file.
    current_hash = calculate_sha256(file_path)

    # Compare the current hash with the registered hash.
    if hmac.compare_digest(current_hash, original_hash):
        print("INTEGRITY VERIFIED: File matches its registered hash.")

        log_verification(
            "SUCCESS",
            "Evidence integrity verified. Current hash matches registered hash."
        )

        return True

    print("INTEGRITY WARNING: File hash does not match!")
    print("The file may have been modified.")

    log_verification(
        "FAILURE",
        "Evidence integrity verification failed. Hash mismatch detected."
    )

    return False


if __name__ == "__main__":
    from backend.auth import authenticate_user

    user = authenticate_user(
        "YOUR_FORENSIC_EXAMINER_USERNAME",
        "YOUR_FORENSIC_EXAMINER_PASSWORD"
    )

    if user:
        verify_evidence("EVD-2026-001", user)
    else:
        print("Login failed.")