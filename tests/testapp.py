
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"

connection = sqlite3.connect(DATABASE_PATH)

try:
    connection.execute("PRAGMA foreign_keys = ON")

    username = "test_investigator"

    # Check whether this test user already exists.
    existing_user = connection.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if existing_user is None:
        connection.execute("""
            INSERT INTO users (
                username,
                password_hash,
                full_name,
                role,
                is_active,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            username,
            "NOT_A_REAL_PASSWORD_HASH",
            "Test Investigator",
            "INVESTIGATOR",
            1,
            datetime.now(timezone.utc).isoformat()
        ))

        connection.commit()
        print("Test user created successfully!")
    else:
        print("Test user already exists.")

    # Retrieve and display the user.
    user = connection.execute("""
        SELECT id, username, full_name, role, is_active, created_at
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    print("\nUser found in the database:")
    print(user)

finally:
    connection.close()
