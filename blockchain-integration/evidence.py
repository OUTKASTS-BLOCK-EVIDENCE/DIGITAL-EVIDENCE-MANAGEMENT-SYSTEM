
import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from backend.auth import has_permission
from backend.audit import record_audit_event
from backend.blockchain_service import register_evidence_on_blockchain
from backend.custody import record_custody_event

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()



def register_evidence(
    evidence_number,
    case_number,
    authenticated_user,
    source_file,
    details=""
):
    """Register evidence after checking the user's permissions."""

    # Ensure the caller supplied an authenticated user.
    if authenticated_user is None:
        raise PermissionError("Login required.")

    source_file = Path(source_file).resolve()

    if not source_file.is_file():
        raise FileNotFoundError("Evidence file not found.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        # Confirm that the user still exists and is active.
        user = connection.execute("""
            SELECT id, username, role
            FROM users
            WHERE id = ? AND username = ? AND is_active = 1
        """, (
            authenticated_user["id"],
            authenticated_user["username"]
        )).fetchone()

        if user is None:
            raise PermissionError("Active authenticated user not found.")

        # Use the role stored in the database, not a role supplied by the caller.
        current_user = {
            "id": user[0],
            "username": user[1],
            "role": user[2]
        }

        # Check whether this user can register evidence.
        if not has_permission(current_user, "register_evidence"):
            raise PermissionError(
                "You do not have permission to register evidence."
            )

        case = connection.execute("""
            SELECT id FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        existing = connection.execute("""
            SELECT id FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

        if existing is not None:
            raise ValueError("Evidence number already exists.")

        # Store a copy of the evidence inside the project.
        storage_dir = PROJECT_ROOT / "storage"
        storage_dir.mkdir(parents=True, exist_ok=True)

        stored_file = storage_dir / f"{evidence_number}_{source_file.name}"

        if stored_file.exists():
            raise FileExistsError(
                "A file with this name already exists in storage."
            )

        stored_file.write_bytes(source_file.read_bytes())

        file_hash = calculate_sha256(stored_file)
        file_size = stored_file.stat().st_size
        now = datetime.now(timezone.utc).isoformat()

        cursor = connection.execute("""
            INSERT INTO evidence (
                evidence_number,
                case_id,
                original_filename,
                stored_filename,
                filepath,
                file_size,
                file_type,
                SHA_256,
                details,
                collected_by,
                collected_at,
                created_at,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            evidence_number,
            case[0],
            source_file.name,
            stored_file.name,
            str(stored_file.relative_to(PROJECT_ROOT)),
            file_size,
            "application/octet-stream",
            file_hash,
            details,
            user[0],
            now,
            now,
            "REGISTERED"
        ))

        evidence_id = cursor.lastrowid
        connection.execute("""
            INSERT INTO blockchain_records (
                evidence_id,
                status,
                updated_at
            )
            VALUES (?, ?, ?)
        """, (
            evidence_id,
            "PENDING",
            now
        ))
        connection.commit()

        print("Evidence registered successfully!")
        print("Evidence number:", evidence_number)
        print("SHA-256:", file_hash)

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    # Submit the evidence hash to the blockchain.
    try:
        blockchain_result = register_evidence_on_blockchain(
            evidence_number,
            file_hash
        )

        # Update the blockchain tracking record.
        connection = sqlite3.connect(DATABASE_PATH)

        try:
            connection.execute("""
                UPDATE blockchain_records
                SET status = ?,
                    transaction_hash = ?,
                    block_number = ?,
                    error_message = NULL,
                    updated_at = ?
                WHERE evidence_id = ?
            """, (
                "CONFIRMED",
                blockchain_result["transaction_hash"],
                blockchain_result["block_number"],
                datetime.now(timezone.utc).isoformat(),
                evidence_id
            ))

            connection.commit()

        finally:
            connection.close()

        print("Blockchain registration successful!")
        print("Transaction hash:", blockchain_result["transaction_hash"])
        print("Block number:", blockchain_result["block_number"])
                # Record the initial cryptographic custody event.
        custody_details = (
            f"Evidence initially registered. "
            f"Blockchain transaction: "
            f"{blockchain_result['transaction_hash']}. "
            f"Block number: {blockchain_result['block_number']}."
        )

        record_custody_event(
            evidence_number=evidence_number,
            authenticated_user=authenticated_user,
            action="REGISTERED",
            description=custody_details
        )

        print("Initial cryptographic custody event recorded.")

        # Record successful registration in the audit log.
        try:
            record_audit_event(
                username=current_user["username"],
                action="EVIDENCE_REGISTERED",
                resource_type="EVIDENCE",
                resource_id=evidence_id,
                details=f"Registered evidence file: {source_file.name}",
                outcome="SUCCESS"
            )
        except Exception as audit_error:
            print("Warning: Blockchain registration succeeded,")
            print("but audit logging failed:", audit_error)

    except Exception as error:

        # Preserve the evidence but mark blockchain registration as failed.
        connection = sqlite3.connect(DATABASE_PATH)

        try:
            connection.execute("""
                UPDATE blockchain_records
                SET status = ?,
                    error_message = ?,
                    updated_at = ?
                WHERE evidence_id = ?
            """, (
                "FAILED",
                str(error),
                datetime.now(timezone.utc).isoformat(),
                evidence_id
            ))

            connection.commit()

        finally:
            connection.close()

        record_audit_event(
            username=current_user["username"],
            action="BLOCKCHAIN_REGISTRATION_FAILED",
            resource_type="EVIDENCE",
            resource_id=evidence_id,
            details=str(error),
            outcome="FAILURE"
        )

        print("Evidence saved in SQLite.")
        print("Blockchain registration failed:", error)
        print("Blockchain status: FAILED")
