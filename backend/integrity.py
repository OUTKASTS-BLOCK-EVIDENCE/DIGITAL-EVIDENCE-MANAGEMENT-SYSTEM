import sqlite3
import hashlib
import hmac
from pathlib import Path

from backend.auth import has_permission
from backend.audit import record_audit_event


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
        # Retrieve the user's current role from the database.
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

        # Check authorization using the role stored in the database.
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