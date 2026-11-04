

import sqlite3
import json
import hashlib
import hmac

from backend.custody import DATABASE_PATH, GENESIS_HASH


def calculate_verification_hash(event_data):
    """Independently calculate the SHA-256 hash of a custody event."""

    event_string = json.dumps(
        event_data,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        event_string.encode("utf-8")
    ).hexdigest()


def verify_chain(evidence_number):
    """Verify the hash-linked custody history of an evidence item."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        # Find the evidence item.
        evidence = connection.execute("""
            SELECT id
            FROM evidence
            WHERE evidence_number = ?
        """, (evidence_number,)).fetchone()

        if evidence is None:
            print("Evidence item not found.")
            return False

        evidence_id = evidence[0]

        # Retrieve custody events in their recorded order.
        events = connection.execute("""
            SELECT
                id,
                evidence_id,
                user_id,
                action,
                event_time,
                description,
                evidence_hash,
                previous_hash,
                event_hash
            FROM custody_events
            WHERE evidence_id = ?
            ORDER BY id ASC
        """, (evidence_id,)).fetchall()

        if not events:
            print("NO EVENTS: No custody history exists.")
            return False

        expected_previous_hash = GENESIS_HASH

        for event in events:

            (
                event_id,
                stored_evidence_id,
                user_id,
                action,
                event_time,
                description,
                evidence_hash,
                previous_hash,
                stored_event_hash
            ) = event

            # Check the link to the preceding event.
            if not isinstance(previous_hash, str) or not hmac.compare_digest(
                previous_hash, expected_previous_hash
            ):
                print(f"CHAIN BROKEN at event ID {event_id}.")
                print("Previous hash does not match.")
                return False

            # Reconstruct the original event data.
            event_data = {
                "evidence_id": stored_evidence_id,
                "user_id": user_id,
                "action": action,
                "event_time": event_time,
                "description": description,
                "evidence_hash": evidence_hash,
                "previous_hash": previous_hash,
            }

            # Independently calculate the expected event hash.
            calculated_hash = calculate_verification_hash(event_data)

            # Compare the calculated and stored hashes.
            if not isinstance(stored_event_hash, str) or not hmac.compare_digest(
                calculated_hash, stored_event_hash
            ):
                print(f"TAMPERING DETECTED at event ID {event_id}.")
                print("Event hash does not match.")
                return False

            # The next event must point to this event's hash.
            expected_previous_hash = stored_event_hash

        print(f"CHAIN VERIFIED for {evidence_number}.")
        print(f"Verified events: {len(events)}")

        return True

    finally:
        connection.close()


if __name__ == "__main__":
    verify_chain("EVD-2026-001")
