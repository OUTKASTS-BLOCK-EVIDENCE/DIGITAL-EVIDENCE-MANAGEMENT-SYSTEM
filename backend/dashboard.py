
import sqlite3

from backend.database import DATABASE_PATH


def get_dashboard_statistics():
    """Retrieve summary statistics for the DEMS dashboard."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        total_cases = connection.execute("""
            SELECT COUNT(*)
            FROM cases
        """).fetchone()[0]

        open_cases = connection.execute("""
            SELECT COUNT(*)
            FROM cases
            WHERE status IN ('OPEN', 'UNDER INVESTIGATION')
        """).fetchone()[0]

        closed_cases = connection.execute("""
            SELECT COUNT(*)
            FROM cases
            WHERE status = 'CLOSED'
        """).fetchone()[0]

        total_evidence = connection.execute("""
            SELECT COUNT(*)
            FROM evidence
        """).fetchone()[0]

        return {
            "total_cases": total_cases,
            "open_cases": open_cases,
            "closed_cases": closed_cases,
            "total_evidence": total_evidence
        }

    finally:
        connection.close()


def get_recent_activity(authenticated_user, limit=5):
    """Return recent audit activity visible to the authenticated user."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        current_user = connection.execute("""
            SELECT id, role
            FROM users
            WHERE id = ?
              AND is_active = 1
              AND account_status = 'APPROVED'
        """, (authenticated_user["id"],)).fetchone()

        if current_user is None:
            raise PermissionError("Your account is not active or approved.")

        if current_user["role"] == "ADMIN":
            rows = connection.execute("""
    SELECT
        users.username,
        audit_logs.action,
        audit_logs.resource_type,
        audit_logs.details,
        audit_logs.timestamp,
        audit_logs.outcome,
        CASE
            WHEN audit_logs.resource_type = 'CASE'
                THEN (SELECT case_number FROM cases
                      WHERE cases.id = audit_logs.reource_id)
            WHEN audit_logs.resource_type = 'EVIDENCE'
                THEN (SELECT evidence_number FROM evidence
                      WHERE evidence.id = audit_logs.reource_id)
            ELSE NULL
        END AS resource_number
    FROM audit_logs
    JOIN users ON audit_logs.user_id = users.id
    ORDER BY audit_logs.id DESC
    LIMIT ?
""", (limit,)).fetchall()
        else:
            rows = connection.execute("""
    SELECT
        users.username,
        audit_logs.action,
        audit_logs.resource_type,
        audit_logs.details,
        audit_logs.timestamp,
        audit_logs.outcome,
        CASE
            WHEN audit_logs.resource_type = 'CASE'
                THEN (SELECT case_number FROM cases
                      WHERE cases.id = audit_logs.reource_id)
            WHEN audit_logs.resource_type = 'EVIDENCE'
                THEN (SELECT evidence_number FROM evidence
                      WHERE evidence.id = audit_logs.reource_id)
            ELSE NULL
        END AS resource_number
    FROM audit_logs
    JOIN users ON audit_logs.user_id = users.id
    WHERE audit_logs.user_id = ?
    ORDER BY audit_logs.id DESC
    LIMIT ?
""", (current_user["id"], limit)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()
