
import hashlib
import secrets
import sqlite3
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"

def register_user(username, password, full_name, role):
    """Register a new user in the DEMS database."""

    allowed_roles = {
        "ADMIN",
        "INVESTIGATOR",
        "FORENSIC EXAMINER",
        "PROSECUTOR"
    }

    # Validate the supplied information.
    if not username.strip() or not full_name.strip():
        raise ValueError("Username and full name cannot be empty.")

    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")

    if role not in allowed_roles:
        raise ValueError("Invalid user role.")

    # Generate a secure password hash.
    stored_hash = hash_password(password)

    # Connect to the database.
    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        connection.execute("""
            INSERT INTO users (
                username,
                password_hash,
                full_name,
                role,
                is_active,
                created_at
            )
            VALUES (?, ?, ?, ?, 1, datetime('now'))
        """, (
            username.strip(),
            stored_hash,
            full_name.strip(),
            role
        ))

        connection.commit()

        print("USER REGISTERED SUCCESSFULLY!")

    except sqlite3.IntegrityError as error:
        connection.rollback()
        print("Registration failed:", error)
        return False

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return True


def authenticate_user(username, password):
    """Authenticate a user using their username and password."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = connection.execute("""
            SELECT id, username, password_hash, full_name, role, is_active
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        if user is None:
            return None

        if user["is_active"] != 1:
            return None

        if not verify_password(password, user["password_hash"]):
            return None

        # Return user information without exposing the password hash.
        return {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": user["role"]
        }

    finally:
        connection.close()



ROLE_PERMISSIONS = {
    "ADMIN": {
        "manage_users",
        "manage_cases",
        "register_evidence",
        "access_evidence",
        "download_evidence",
        "analyse_evidence",
        "verify_integrity",
        "manage_custody",
        "review_records",
        "generate_court_reports"
    },

    "INVESTIGATOR": {
        "manage_cases",
        "register_evidence",
        "access_evidence",
        "download_evidence",
        "manage_custody"
    },

    "FORENSIC EXAMINER": {
        "access_evidence",
        "download_evidence",
        "analyse_evidence",
        "verify_integrity",
        "manage_custody"
    },

    "PROSECUTOR": {
        "access_evidence",
        "download_evidence",
        "review_records",
        "generate_court_reports"
    }
}

def has_permission(user, permission):
    """Check whether an authenticated user has a particular permission."""

    if user is None:
        return False

    user_role = user["role"]

    permissions = ROLE_PERMISSIONS.get(user_role, set())

    return permission in permissions



def hash_password(password):
    """Convert a password into a secure salted hash."""

    # Generate a random 16-byte salt.
    salt = secrets.token_bytes(16)

    # Derive a hash from the password and salt.
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        600000
    )

    # Store the salt and hash together as hexadecimal text.
    return salt.hex() + ":" + password_hash.hex()


def verify_password(password, stored_hash):
    """Check whether a password matches its stored hash."""

    try:
        # Separate the salt and original hash.
        salt_hex, original_hash = stored_hash.split(":")

        # Convert the salt back into bytes.
        salt = bytes.fromhex(salt_hex)

        # Hash the password using the original salt.
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            600000
        )

        # Compare the newly calculated hash with the stored hash.
        return secrets.compare_digest(
            new_hash.hex(),
            original_hash
        )

    except (ValueError, TypeError):
        return False
