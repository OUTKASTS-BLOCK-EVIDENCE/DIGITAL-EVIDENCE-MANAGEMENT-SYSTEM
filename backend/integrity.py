import sqlite3
import hashlib
import hmac
from pathlib import Path

from backend.auth import has_permission
from backend.audit import record_audit_event
from backend.blockchain_service import verify_evidence_on_blockchain

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_evidence(evidence_number, authenticated_user):
    """Verify evidence integrity for an authorized user."""

    if authenticated_user is None:
        raise PermissionError("Authentication required.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user_record = connection.execute(
            """
            SELECT id, username, full_name, role
            FROM users
            WHERE id = ? AND username = ? AND is_active = 1
        """,
            (authenticated_user.get("id"), authenticated_user.get("username")),
        ).fetchone()

        if user_record is None:
            raise PermissionError("User is inactive or does not exist.")

        current_user = {
            "id": user_record[0],
            "username": user_record[1],
            "full_name": user_record[2],
            "role": user_record[3],
        }

        if not has_permission(current_user, "verify_integrity"):
            raise PermissionError(
                f"{current_user['role']} is not authorized "
                "to verify evidence integrity."
            )

        record = connection.execute(
            """
            SELECT id, filepath, SHA_256
            FROM evidence
            WHERE evidence_number = ?
        """,
            (evidence_number,),
        ).fetchone()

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
            outcome=outcome,
        )

    def verification_result(
        status,
        local_status,
        blockchain_status,
        original_hash=None,
        current_hash=None,
        message="",
    ):
        return {
            "status": status,
            "local_status": local_status,
            "blockchain_status": blockchain_status,
            "original_hash": original_hash,
            "current_hash": current_hash,
            "message": message,
            "evidence_number": evidence_number,
            "examiner": current_user["username"],
        }

    if record is None:
        message = "Evidence record not found."
        log_verification("FAILURE", message)

        return verification_result(
            "NOT FOUND", "NOT CHECKED", "NOT CHECKED", message=message
        )

    _, stored_path, original_hash = record

    project_root = PROJECT_ROOT.resolve()
    file_path = (project_root / stored_path).resolve()

    if not file_path.is_relative_to(project_root):
        message = "Invalid evidence file path."
        log_verification("FAILURE", message)

        return verification_result(
            "INCOMPLETE",
            "NOT CHECKED",
            "NOT CHECKED",
            original_hash=original_hash,
            message=message,
        )

    if not file_path.is_file():
        message = "Evidence file is missing."
        log_verification("FAILURE", message)

        return verification_result(
            "INCOMPLETE",
            "NOT CHECKED",
            "NOT CHECKED",
            original_hash=original_hash,
            message=message,
        )

    current_hash = calculate_sha256(file_path)

    if not hmac.compare_digest(current_hash, original_hash):
        message = "The current file hash does not match the registered hash."

        log_verification("FAILURE", message)

        return verification_result(
            "COMPROMISED", "FAILED", "NOT CHECKED", original_hash, current_hash, message
        )

    print("Local integrity check passed.")

    try:
        blockchain_verified = verify_evidence_on_blockchain(
            evidence_number, original_hash
        )

    except Exception as error:
        message = f"Blockchain verification could not be completed: {error}"

        log_verification("FAILURE", message)

        return verification_result(
            "INCOMPLETE", "PASSED", "UNAVAILABLE", original_hash, current_hash, message
        )

    if not blockchain_verified:
        message = "The registered hash does not match the blockchain record."

        log_verification("FAILURE", message)

        return verification_result(
            "COMPROMISED", "PASSED", "FAILED", original_hash, current_hash, message
        )

    message = "Both local and blockchain verification checks passed."

    log_verification(
        "SUCCESS",
        "Evidence integrity verified. SHA-256 matches both "
        "SQLite and blockchain records.",
    )

    return verification_result(
        "VERIFIED", "PASSED", "PASSED", original_hash, current_hash, message
    )
