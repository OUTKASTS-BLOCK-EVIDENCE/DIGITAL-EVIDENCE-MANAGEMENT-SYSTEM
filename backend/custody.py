import sqlite3
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

from backend.auth import has_permission
from backend.blockchain_service import (
    record_access_on_blockchain,
    record_analysis_on_blockchain,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"

GENESIS_HASH = "0" * 64


# Each action requires a specific permission.
ACTION_PERMISSIONS = {
    "COLLECTED": "manage_custody",
    "REGISTERED": "register_evidence",
    "ACCESSED": "access_evidence",
    "TRANSFERRED": "manage_custody",
    "ANALYSED": "analyse_evidence",
    "INTEGRITY_VERIFIED": "verify_integrity",
    "ARCHIVED": "manage_custody",
}


def calculate_event_hash(event_data):
    """Calculate the SHA-256 hash of a custody event."""

    event_string = json.dumps(
        event_data,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        event_string.encode("utf-8")
    ).hexdigest()


def get_active_user(connection, authenticated_user):
    """Retrieve the user's current details from the database."""

    if authenticated_user is None:
        raise PermissionError("Authentication required.")

    user = connection.execute("""
        SELECT id, username, full_name, role
        FROM users
        WHERE id = ? AND username = ? AND is_active = 1
    """, (
        authenticated_user.get("id"),
        authenticated_user.get("username")
    )).fetchone()

    if user is None:
        raise PermissionError("User is not active or does not exist.")

    return {
        "id": user[0],
        "username": user[1],
        "full_name": user[2],
        "role": user[3]
    }


def record_custody_event(
    evidence_number,
    authenticated_user,
    action,
    description=""
):
    """Record an authorized custody event and link it to the previous event."""

    if action not in ACTION_PERMISSIONS:
        raise ValueError("Invalid custody action.")

    required_permission = ACTION_PERMISSIONS[action]

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        # Acquire a write lock before reading the previous hash.
        connection.execute("BEGIN IMMEDIATE")

        current_user = get_active_user(
            connection,
            authenticated_user
        )

        if not has_permission(current_user, required_permission):
            raise PermissionError(
                f"{current_user['role']} is not authorized "
                f"to perform {action}."
            )

        evidence = connection.execute("""
            SELECT id, SHA_256
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

        if evidence is None:
            raise ValueError("Evidence item not found.")

        evidence_id, evidence_hash = evidence
        user_id = current_user["id"]

        now = datetime.now(timezone.utc).isoformat()

        previous_event = connection.execute("""
            SELECT event_hash
            FROM custody_events
            WHERE evidence_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (evidence_id,)).fetchone()

        previous_hash = (
            GENESIS_HASH if previous_event is None
            else previous_event[0]
        )

        event_data = {
            "evidence_id": evidence_id,
            "user_id": user_id,
            "action": action,
            "event_time": now,
            "description": description,
            "evidence_hash": evidence_hash,
            "previous_hash": previous_hash,
        }

        event_hash = calculate_event_hash(event_data)

        cursor = connection.execute(
            """
            INSERT INTO custody_events (
                evidence_id,
                user_id,
                action,
                event_time,
                description,
                evidence_hash,
                previous_hash,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                evidence_id,
                user_id,
                action,
                now,
                description,
                evidence_hash,
                previous_hash,
                event_hash,
            ),
        )
        custody_event_id = cursor.lastrowid

        # Record the corresponding audit event.
        connection.execute("""
            INSERT INTO audit_logs (
                user_id,
                action,
                resource_type,
                reource_id,
                details,
                timestamp,
                outcome
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            "CUSTODY_EVENT_RECORDED",
            "EVIDENCE",
            evidence_id,
            f"Custody action: {action}. {description}",
            now,
            "SUCCESS"
        ))

        # Commit both records together.
        connection.commit()

        print("Custody event recorded successfully!")
        print("Audit event recorded successfully!")
        print("Evidence hash:", evidence_hash)
        print("Previous hash:", previous_hash)
        print("Event hash:", event_hash)

        # Submit supported custody actions to the blockchain.
        if action in ("ACCESSED", "ANALYSED"):
            try:
                blockchain_details = (
                    f"User: {current_user['username']}; "
                    f"Action: {action}; "
                    f"Description: {description}; "
                    f"Event hash: {event_hash}"
                )

                if action == "ACCESSED":
                    blockchain_result = record_access_on_blockchain(
                        evidence_number,
                        blockchain_details
                    )
                else:
                    blockchain_result = record_analysis_on_blockchain(
                        evidence_number,
                        blockchain_details
                    )

                blockchain_status = "CONFIRMED"

            except Exception as error:
                print("Blockchain submission failed:", error)
                blockchain_result = None
                blockchain_status = "FAILED"

            # Update the blockchain tracking information in SQLite.
            update_connection = sqlite3.connect(DATABASE_PATH)

            try:
                update_connection.execute("""
                    UPDATE custody_events
                    SET blockchain_status = ?,
                        blockchain_tx_hash = ?,
                        blockchain_block_number = ?
                    WHERE id = ?
                """, (
                    blockchain_status,
                    blockchain_result["transaction_hash"]
                    if blockchain_result else None,
                    blockchain_result["block_number"]
                    if blockchain_result else None,
                    custody_event_id
                ))

                update_connection.commit()

            finally:
                update_connection.close()

            print("Blockchain status:", blockchain_status)

        return event_hash

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def show_custody_history(evidence_number, authenticated_user):
    """Display custody history to an authorized user."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        current_user = get_active_user(
            connection,
            authenticated_user
        )

        # Prosecutors can review records; other authorized roles
        # can view them through their evidence-access permission.
        can_access = (
            has_permission(current_user, "access_evidence")
            or has_permission(current_user, "review_records")
        )

        if not can_access:
            raise PermissionError(
                f"{current_user['role']} cannot view custody history."
            )

        history = connection.execute("""
            SELECT
                custody_events.action,
                users.username,
                custody_events.event_time,
                custody_events.description,
                custody_events.evidence_hash,
                custody_events.previous_hash,
                custody_events.event_hash
            FROM custody_events
            JOIN evidence
                ON custody_events.evidence_id = evidence.id
            JOIN users
                ON custody_events.user_id = users.id
            WHERE evidence.evidence_number = ?
            ORDER BY custody_events.id
        """, (evidence_number,)).fetchall()

        return history
    finally:
        connection.close()
