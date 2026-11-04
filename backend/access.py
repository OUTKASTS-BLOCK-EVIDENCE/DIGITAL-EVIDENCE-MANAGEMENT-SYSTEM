import sqlite3
from pathlib import Path

from backend.auth import has_permission
from backend.audit import record_audit_event


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


def get_authorized_user(connection, authenticated_user):
    """Confirm that the authenticated user is still active."""

    if authenticated_user is None:
        raise PermissionError("Login required.")

    user = connection.execute("""
        SELECT id, username, full_name, role
        FROM users
        WHERE id = ? AND username = ? AND is_active = 1
    """, (
        authenticated_user.get("id"),
        authenticated_user.get("username")
    )).fetchone()

    if user is None:
        raise PermissionError("Active authenticated user not found.")

    return {
        "id": user[0],
        "username": user[1],
        "full_name": user[2],
        "role": user[3]
    }


def get_evidence_metadata(evidence_number, authenticated_user):
    """Retrieve evidence metadata for an authorized user."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        current_user = get_authorized_user(
            connection,
            authenticated_user
        )

        if not has_permission(current_user, "access_evidence"):
            raise PermissionError(
                "You do not have permission to access evidence."
            )

        record = connection.execute("""
            SELECT
                evidence.id,
                evidence.evidence_number,
                cases.case_number,
                evidence.original_filename,
                evidence.stored_filename,
                evidence.file_size,
                evidence.file_type,
                evidence.SHA_256,
                evidence.details,
                users.username,
                evidence.collected_at,
                evidence.created_at,
                evidence.status
            FROM evidence
            JOIN cases
                ON evidence.case_id = cases.id
            JOIN users
                ON evidence.collected_by = users.id
            WHERE evidence.evidence_number = ?
        """, (evidence_number,)).fetchone()

    finally:
        connection.close()

    if record is None:
        raise ValueError("Evidence record not found.")

    (
        evidence_id,
        number,
        case_number,
        original_filename,
        stored_filename,
        file_size,
        file_type,
        sha256,
        details,
        collected_by,
        collected_at,
        created_at,
        status
    ) = record

    # Record the metadata access.
    record_audit_event(
        username=current_user["username"],
        action="EVIDENCE_METADATA_ACCESSED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        details=f"Viewed metadata for {number}.",
        outcome="SUCCESS"
    )

    return {
        "id": evidence_id,
        "evidence_number": number,
        "case_number": case_number,
        "original_filename": original_filename,
        "stored_filename": stored_filename,
        "file_size": file_size,
        "file_type": file_type,
        "sha256": sha256,
        "details": details,
        "collected_by": collected_by,
        "collected_at": collected_at,
        "created_at": created_at,
        "status": status
    }



def access_evidence_file(evidence_number, authenticated_user):
    """Retrieve the stored evidence file after checking permissions."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        current_user = get_authorized_user(
            connection,
            authenticated_user
        )

        if not has_permission(current_user, "access_evidence"):
            raise PermissionError(
                "You do not have permission to access evidence files."
            )

        record = connection.execute("""
            SELECT id, filepath, stored_filename
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

    finally:
        connection.close()

    if record is None:
        raise ValueError("Evidence record not found.")

    evidence_id, stored_path, stored_filename = record

    # Resolve the storage directory and evidence file.
    storage_dir = (PROJECT_ROOT / "storage").resolve()
    file_path = (PROJECT_ROOT / stored_path).resolve()

    # Prevent access to files outside the evidence storage directory.
    if not file_path.is_relative_to(storage_dir):
        raise PermissionError("Invalid evidence storage path.")

    if not file_path.is_file():
        raise FileNotFoundError("Stored evidence file not found.")

    record_audit_event(
        username=current_user["username"],
        action="EVIDENCE_FILE_ACCESSED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        details=f"Accessed evidence file: {stored_filename}",
        outcome="SUCCESS"
    )

    print("Evidence file accessed successfully!")

    return file_path

def download_evidence(evidence_number, authenticated_user):
    """Prepare an authorized evidence file for downloading."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        current_user = get_authorized_user(
            connection,
            authenticated_user
        )

        if not has_permission(current_user, "download_evidence"):
            raise PermissionError(
                "You do not have permission to download evidence."
            )

        record = connection.execute("""
            SELECT id, filepath, stored_filename, file_type
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

    finally:
        connection.close()

    if record is None:
        raise ValueError("Evidence record not found.")

    evidence_id, stored_path, stored_filename, file_type = record

    storage_dir = (PROJECT_ROOT / "storage").resolve()
    file_path = (PROJECT_ROOT / stored_path).resolve()

    if not file_path.is_relative_to(storage_dir):
        raise PermissionError("Invalid evidence storage path.")

    if not file_path.is_file():
        raise FileNotFoundError("Stored evidence file not found.")

    # Read the file without modifying the stored original.
    file_data = file_path.read_bytes()

    record_audit_event(
        username=current_user["username"],
        action="EVIDENCE_DOWNLOADED",
        resource_type="EVIDENCE",
        resource_id=evidence_id,
        details=f"Downloaded evidence file: {stored_filename}",
        outcome="SUCCESS"
    )

    print("Evidence prepared for download successfully!")

    return stored_filename, file_data, file_type