import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from backend.auth import has_permission
from backend.audit import record_audit_event
from backend.blockchain_service import register_evidence_on_blockchain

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

        connection.commit()

        print("Evidence registered successfully!")
        print("Evidence number:", evidence_number)
        print("SHA-256:", file_hash)

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    # Record the successful registration in the audit log.
    # Record the successful registration in the audit log.
    # Record the successful registration in the audit log.
    record_audit_event(
        username=current_user["username"],
        action="EVIDENCE_REGISTERED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        details=f"Registered evidence file: {source_file.name}",
        outcome="SUCCESS",
    )

    # Attempt blockchain registration without undoing SQLite registration.
    try:
        blockchain_result = register_evidence_on_blockchain(evidence_number, file_hash)

        connection = sqlite3.connect(DATABASE_PATH)

        try:
            connection.execute(
                """
                UPDATE evidence
                SET blockchain_status = 'CONFIRMED',
                    blockchain_tx_hash = ?,
                    blockchain_block_number = ?
                WHERE id = ?
            """,
                (
                    blockchain_result["transaction_hash"],
                    blockchain_result["block_number"],
                    evidence_id,
                ),
            )

            connection.commit()

        finally:
            connection.close()

        print("Blockchain registration successful!")

    except Exception as error:
        print("Blockchain registration failed:", error)

        try:
            connection = sqlite3.connect(DATABASE_PATH)

            try:
                connection.execute(
                    """
                    UPDATE evidence
                    SET blockchain_status = 'FAILED'
                    WHERE id = ?
                """,
                    (evidence_id,),
                )

                connection.commit()

            finally:
                connection.close()

        except sqlite3.Error as database_error:
            print("Could not update blockchain status:", database_error)

    return evidence_id
