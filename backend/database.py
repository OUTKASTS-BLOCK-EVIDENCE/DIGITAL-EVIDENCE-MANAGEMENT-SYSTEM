import sqlite3
from pathlib import Path


# Find the main project folder.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Define the locations of our database files.
DATABASE_DIR = PROJECT_ROOT / "database"
DATABASE_PATH = DATABASE_DIR / "evidence.db"
SCHEMA_PATH = DATABASE_DIR / "schema.sql"


def initialize_database():
    # Make sure the database folder exists.
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    # Read the SQL instructions from schema.sql.
    schema = SCHEMA_PATH.read_text(encoding="utf-8")

    # Connect to the SQLite database.
    connection = sqlite3.connect(DATABASE_PATH)

    try:
        # Enforce foreign-key relationships.
        connection.execute("PRAGMA foreign_keys = ON")

        # Create the tables and indexes defined in schema.sql.
        connection.executescript(schema)
        # Check whether blockchain tracking columns exist.
        columns = [
            row[1]
            for row in connection.execute("PRAGMA table_info(evidence)").fetchall()
        ]

        # Add missing blockchain tracking columns.
        if "blockchain_status" not in columns:
            connection.execute("""
                ALTER TABLE evidence
                ADD COLUMN blockchain_status TEXT NOT NULL DEFAULT 'PENDING'
            """)

        if "blockchain_tx_hash" not in columns:
            connection.execute("""
                ALTER TABLE evidence
                ADD COLUMN blockchain_tx_hash TEXT
            """)

        if "blockchain_block_number" not in columns:
            connection.execute("""
                ALTER TABLE evidence
                ADD COLUMN blockchain_block_number INTEGER
            """)
        # Check whether blockchain tracking columns exist in custody_events.
        custody_columns = [
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(custody_events)"
            ).fetchall()
        ]

        # Add missing blockchain tracking columns.
        if "blockchain_status" not in custody_columns:
            connection.execute("""
                ALTER TABLE custody_events
                ADD COLUMN blockchain_status TEXT NOT NULL DEFAULT 'PENDING'
            """)

        if "blockchain_tx_hash" not in custody_columns:
            connection.execute("""
                ALTER TABLE custody_events
                ADD COLUMN blockchain_tx_hash TEXT
            """)

        if "blockchain_block_number" not in custody_columns:
            connection.execute("""
                ALTER TABLE custody_events
                ADD COLUMN blockchain_block_number INTEGER
            """)

        print("Database initialized successfully!")
        print(f"Database location: {DATABASE_PATH}")

    finally:
        # Always close the database connection.
        connection.close()


if __name__ == "__main__":
    initialize_database()
