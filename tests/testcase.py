
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"

connection = sqlite3.connect(DATABASE_PATH)

try:
    connection.execute("PRAGMA foreign_keys = ON")

    # Find the investigator who will create the case.
    user = connection.execute(
        "SELECT id FROM users WHERE username = ?",
        ("test_investigator",)
    ).fetchone()

    if user is None:
        raise ValueError("Test investigator not found. Run test_database.py first.")

    user_id = user[0]
    now = datetime.now(timezone.utc).isoformat()

    case_number = "CASE-2026-001"

    # Create the case only if it doesn't already exist.
    existing_case = connection.execute(
        "SELECT id FROM cases WHERE case_number = ?",
        (case_number,)
    ).fetchone()

    if existing_case is None:
        connection.execute("""
            INSERT INTO cases (
                case_number,
                title,
                details,
                status,
                created_by,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            case_number,
            "Test Digital Investigation",
            "A sample case for testing our DEMS database.",
            "OPEN",
            user_id,
            now,
            now
        ))

        connection.commit()
        print("Test case created successfully!")
    else:
        print("Test case already exists.")

    # Retrieve the case and the user who created it.
    result = connection.execute("""
        SELECT
            cases.case_number,
            cases.title,
            cases.status,
            users.username
        FROM cases
        JOIN users ON cases.created_by = users.id
        WHERE cases.case_number = ?
    """, (case_number,)).fetchone()

    print("\nCase details:")
    print(result)

finally:
    connection.close()
