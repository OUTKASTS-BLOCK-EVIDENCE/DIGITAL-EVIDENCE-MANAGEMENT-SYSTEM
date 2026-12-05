
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from backend.time_utils import format_kenya_time


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


def record_audit_event(
    username,
    action,
    resource_type=None,
    resource_id=None,
    details=None,
    outcome="SUCCESS"
):
    """Record a user's activity in the audit log."""

    allowed_outcomes = {"SUCCESS", "FAILURE"}

    if outcome not in allowed_outcomes:
        raise ValueError("Invalid audit outcome.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        # Find the user performing the action.
        user = connection.execute("""
            SELECT id
            FROM users
            WHERE username = ? AND is_active = 1
        """, (username,)).fetchone()

        if user is None:
            raise ValueError("Active user not found.")

        user_id = user[0]

        # Generate the current UTC timestamp.
        now = datetime.now(timezone.utc).isoformat()

        # Insert the activity into the audit log.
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
            action,
            resource_type,
            resource_id,
            details,
            now,
            outcome
        ))

        connection.commit()

        print("Audit event recorded successfully!")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def show_audit_logs():
    """Display recorded audit activities."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        logs = connection.execute("""
            SELECT
                users.username,
                audit_logs.action,
                audit_logs.resource_type,
                audit_logs.reource_id,
                audit_logs.details,
                audit_logs.timestamp,
                audit_logs.outcome
            FROM audit_logs
            JOIN users
                ON audit_logs.user_id = users.id
            ORDER BY audit_logs.id DESC
        """).fetchall()

        if not logs:
            print("No audit records found.")
            return

        print("\nSYSTEM AUDIT LOGS")

        for log in logs:
            username, action, resource_type, resource_id, details, timestamp, outcome = log

            print("\nUser:", username)
            print("Action:", action)
            print("Resource type:", resource_type or "None")
            print("Resource ID:", resource_id or "None")
            print("Details:", details or "None")
            print("Timestamp:", format_kenya_time(timestamp))
            print("Outcome:", outcome)

    finally:
        connection.close()
