

import sqlite3
import json
import hashlib
import hmac

from backend.custody import DATABASE_PATH, GENESIS_HASH


def calculate_verification_hash(event_data):
    event_string = json.dumps(
        event_data,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        event_string.encode("utf-8")
    ).hexdigest()


def verify_chain_on_connection(connection, evidence_number):

    evidence = connection.execute("""
        SELECT id FROM evidence
        WHERE evidence_number = ?
    """, (evidence_number,)).fetchone()

    if evidence is None:
        return False

    events = connection.execute("""
        SELECT id, evidence_id, user_id, action, event_time,
               description, evidence_hash, previous_hash, event_hash
        FROM custody_events
        WHERE evidence_id = ?
        ORDER BY id ASC
    """, (evidence[0],)).fetchall()

    if not events:
        return False

    expected_previous_hash = GENESIS_HASH

    for event in events:
        (
            event_id, evidence_id, user_id, action,
            event_time, description, evidence_hash,
            previous_hash, stored_event_hash
        ) = event

        if not isinstance(previous_hash, str) or not hmac.compare_digest(
            previous_hash, expected_previous_hash
        ):
            print(f"CHAIN BROKEN at event ID {event_id}.")
            return False

        event_data = {
            "evidence_id": evidence_id,
            "user_id": user_id,
            "action": action,
            "event_time": event_time,
            "description": description,
            "evidence_hash": evidence_hash,
            "previous_hash": previous_hash,
        }

        calculated_hash = calculate_verification_hash(event_data)

        if not isinstance(stored_event_hash, str) or not hmac.compare_digest(
            calculated_hash, stored_event_hash
        ):
            print(f"TAMPERING DETECTED at event ID {event_id}.")
            return False

        expected_previous_hash = stored_event_hash

    return True


connection = sqlite3.connect(DATABASE_PATH)

try:
    evidence = connection.execute("""
        SELECT id FROM evidence
        WHERE evidence_number = ?
    """, ("EVD-2026-002",)).fetchone()

    if evidence is None:
        raise RuntimeError("Evidence item not found.")

    event = connection.execute("""
        SELECT id, description
        FROM custody_events
        WHERE evidence_id = ?
        ORDER BY id ASC
        LIMIT 1
    """, (evidence[0],)).fetchone()

    if event is None:
        raise RuntimeError("No custody event found.")

    event_id, original_description = event

    try:
        connection.execute("""
            UPDATE custody_events
            SET description = ?
            WHERE id = ?
        """, ("UNAUTHORIZED MODIFICATION", event_id))

        print("Running verifier against modified record...\n")

        result = verify_chain_on_connection(
            connection, "EVD-2026-002"
        )

        if result is False:
            print("\nSUCCESS: Tampering was detected.")
        else:
            print("\nFAILURE: Tampering was not detected.")

    finally:
        connection.rollback()
        print("\nOriginal database record restored.")

finally:
    connection.close()
