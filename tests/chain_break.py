
import sqlite3

from backend.custody import DATABASE_PATH
from tests.tampering import verify_chain_on_connection

connection = sqlite3.connect(DATABASE_PATH)

try:
    event = connection.execute("""
        SELECT id, previous_hash
        FROM custody_events
        WHERE evidence_id = (
            SELECT id FROM evidence
            WHERE evidence_number = ?
        )
        ORDER BY id ASC
        LIMIT 2
    """, ("EVD-2026-002",)).fetchall()

    if len(event) < 2:
        raise RuntimeError("At least two custody events are required.")

    second_event_id = event[1][0]

    try:
        connection.execute("""
            UPDATE custody_events
            SET previous_hash = ?
            WHERE id = ?
        """, ("f" * 64, second_event_id))

        print("Running verifier against broken chain...\n")

        result = verify_chain_on_connection(
            connection, "EVD-2026-002"
        )

        if result is False:
            print("\nSUCCESS: Broken chain detected.")
        else:
            print("\nFAILURE: Broken chain was not detected.")

    finally:
        connection.rollback()
        print("\nOriginal database record restored.")

finally:
    connection.close()
