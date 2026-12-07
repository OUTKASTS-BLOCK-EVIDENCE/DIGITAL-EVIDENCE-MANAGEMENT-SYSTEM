

import sqlite3
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

from backend.auth import has_permission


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
        SELECT id, username, full_name, role, wallet_address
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
        "role": user[3],
        "wallet_address": user[4]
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

        connection.execute("""
            INSERT INTO custody_events (
                evidence_id,
                user_id,
                action,
                event_time,
                details,
                evidence_hash,
                previous_hash,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            evidence_id,
            user_id,
            action,
            now,
            description,
            evidence_hash,
            previous_hash,
            event_hash
        ))

        # Record the corresponding audit event.
        connection.execute("""
            INSERT INTO audit_logs (
                user_id,
                action,
                resource_type,
                resource_id,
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
                custody_events.details,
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

        if not history:
            print("No custody events recorded yet.")
            return

        print(f"\nCustody history for {evidence_number}:")

        for event in history:
            (
                action, username, event_time, description,
                evidence_hash, previous_hash, event_hash
            ) = event

            print("\nAction:", action)
            print("User:", username)
            print("Time:", event_time)
            print("Description:", description or "None")
            print("Evidence hash:", evidence_hash)
            print("Previous hash:", previous_hash)
            print("Event hash:", event_hash)

    finally:
        connection.close()
        
def transfer_evidence_custody(
    evidence_number,
    authenticated_user,
    new_custodian_username
):
    """Transfer evidence custody and record the event in SQLite."""

    from backend.blockchain_service import transfer_custody_on_blockchain

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        # Retrieve and validate the authenticated user.
        current_user = get_active_user(
            connection,
            authenticated_user
        )

        if not has_permission(current_user, "manage_custody"):
            raise PermissionError(
                "You are not authorized to transfer evidence custody."
            )

        if not current_user["wallet_address"]:
            raise ValueError(
                "The current user has no registered blockchain wallet."
            )

        # Retrieve the receiving custodian.
        recipient = connection.execute("""
            SELECT id, username, full_name, wallet_address
            FROM users
            WHERE username = ? AND is_active = 1
        """, (new_custodian_username,)).fetchone()

        if recipient is None:
            raise ValueError(
                "The receiving user does not exist or is inactive."
            )

        recipient_id, recipient_username, recipient_name, recipient_wallet = recipient

        if not recipient_wallet:
            raise ValueError(
                "The receiving user has no registered blockchain wallet."
            )

        # Retrieve the evidence record.
        evidence = connection.execute("""
            SELECT id, SHA_256
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

        if evidence is None:
            raise ValueError("Evidence item not found.")

        evidence_id, evidence_hash = evidence

        now = datetime.now(timezone.utc).isoformat()

        # Submit and verify the blockchain custody transfer.
        blockchain_result = transfer_custody_on_blockchain(
            evidence_number,
            current_user["wallet_address"],
            recipient_wallet
        )

        # Prepare the custody event details.
        details_data = {
            "description": "Evidence custody transferred.",
            "from_user": current_user["username"],
            "from_wallet": blockchain_result["from"],
            "to_user": recipient_username,
            "to_wallet": blockchain_result["to"],
            "transaction_hash": blockchain_result["transaction_hash"],
            "block_number": blockchain_result["block_number"]
        }

        details = json.dumps(
            details_data,
            sort_keys=True
        )

        # Retrieve the previous custody event hash.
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

        # Build the cryptographic custody event.
        event_data = {
            "evidence_id": evidence_id,
            "user_id": current_user["id"],
            "action": "TRANSFERRED",
            "event_time": now,
            "description": details,
            "evidence_hash": evidence_hash,
            "previous_hash": previous_hash
        }

        event_hash = calculate_event_hash(event_data)

        # Save the custody event.
        connection.execute("""
            INSERT INTO custody_events (
                evidence_id,
                user_id,
                action,
                event_time,
                details,
                evidence_hash,
                previous_hash,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            evidence_id,
            current_user["id"],
            "TRANSFERRED",
            now,
            details,
            evidence_hash,
            previous_hash,
            event_hash
        ))

        # Save the corresponding audit record.
        connection.execute("""
            INSERT INTO audit_logs (
                user_id,
                action,
                resource_type,
                resource_id,
                details,
                timestamp,
                outcome
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            current_user["id"],
            "CUSTODY_TRANSFERRED",
            "EVIDENCE",
            evidence_id,
            details,
            now,
            "SUCCESS"
        ))

        connection.commit()

        print("\nCUSTODY TRANSFER SUCCESSFUL")
        print("Evidence:", evidence_number)
        print("From:", current_user["username"])
        print("To:", recipient_username)
        print("Previous wallet:", blockchain_result["from"])
        print("New wallet:", blockchain_result["to"])
        print("Transaction:", blockchain_result["transaction_hash"])
        print("Block:", blockchain_result["block_number"])
        print("Custody event hash:", event_hash)

        return blockchain_result

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
