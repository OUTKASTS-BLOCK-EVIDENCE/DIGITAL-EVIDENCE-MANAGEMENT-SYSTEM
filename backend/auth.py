
import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


ALLOWED_ROLES = {
    "ADMIN",
    "INVESTIGATOR",
    "FORENSIC EXAMINER",
    "PROSECUTOR"
}


class AuthenticationError(Exception):
    """Raised when an account cannot be authenticated."""
    pass


# --------------------------------------------------
# USER REGISTRATION
# --------------------------------------------------

def register_user(username, password, full_name, role):
    """
    Register a new user.

    New accounts are PENDING until an administrator
    approves them.
    """

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username cannot be empty.")

    if not isinstance(full_name, str) or not full_name.strip():
        raise ValueError("Full name cannot be empty.")

    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")

    if role not in ALLOWED_ROLES:
        raise ValueError("Invalid user role.")

    stored_hash = hash_password(password)
    created_at = datetime.now(timezone.utc).isoformat()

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
                created_at,
                account_status,
                requested_role,
                approved_by,
                approved_at
            )
            VALUES (?, ?, ?, ?, 1, ?, 'PENDING', ?, NULL, NULL)
        """, (
            username.strip(),
            stored_hash,
            full_name.strip(),
            role,
            created_at,
            role
        ))

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        connection.rollback()
        return False

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# --------------------------------------------------
# USER AUTHENTICATION
# --------------------------------------------------

def authenticate_user(username, password, selected_role=None):
    """
    Authenticate a user.

    The selected role must match the role stored in the
    database. Permissions are always based on the stored role.
    """

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = connection.execute("""
            SELECT
                id,
                username,
                password_hash,
                full_name,
                role,
                is_active,
                account_status
            FROM users
            WHERE username = ?
        """, (username.strip(),)).fetchone()

        if user is None:
            return None

        # Verify the password before revealing account status.
        if not verify_password(password, user["password_hash"]):
            return None

        if user["account_status"] == "PENDING":
            raise AuthenticationError(
                "Your account is awaiting administrator approval."
            )

        if user["account_status"] == "REJECTED":
            raise AuthenticationError(
                "Your registration was not approved."
            )

        if (
            user["account_status"] == "DEACTIVATED"
            or user["is_active"] != 1
        ):
            raise AuthenticationError(
                "Your account is inactive. Contact an administrator."
            )

        if user["account_status"] != "APPROVED":
            raise AuthenticationError(
                "Your account cannot currently be accessed."
            )

        if selected_role is not None and selected_role != user["role"]:
            raise AuthenticationError(
                "The selected role does not match your assigned account role."
            )

        return {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": user["role"]
        }

    finally:
        connection.close()


# --------------------------------------------------
# ROLE PERMISSIONS
# --------------------------------------------------

ROLE_PERMISSIONS = {
    "ADMIN": {
        "manage_users",
        "manage_cases",
        "register_evidence",
        "access_evidence",
        "download_evidence",
        "receive_evidence",
        "analyse_evidence",
        "submit_forensic_reports",
        "review_forensic_reports",
        "verify_integrity",
        "manage_custody",
        "view_custody",
        "review_records",
        "prepare_court_documents",
        "generate_court_reports",
        "manage_court_filings"
    },

    "INVESTIGATOR": {
        "manage_cases",
        "register_evidence",
        "access_evidence",
        "download_evidence",
        "manage_custody",
        "view_custody",
        "verify_integrity"
    },

    "FORENSIC EXAMINER": {
        "access_evidence",
        "download_evidence",
        "receive_evidence",
        "analyse_evidence",
        "submit_forensic_reports",
        "verify_integrity",
        "manage_custody",
        "view_custody"
    },

    "PROSECUTOR": {
        "access_evidence",
        "download_evidence",
        "view_custody",
        "review_records",
        "review_forensic_reports",
        "prepare_court_documents",
        "generate_court_reports",
        "manage_court_filings"
    }
}

def has_permission(user, permission):
    """Check whether an authenticated user has a permission."""

    if user is None:
        return False

    user_role = user["role"]
    permissions = ROLE_PERMISSIONS.get(user_role, set())

    return permission in permissions


# --------------------------------------------------
# PASSWORD HASHING
# --------------------------------------------------

def hash_password(password):
    """Convert a password into a secure salted hash."""

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        600000
    )

    return salt.hex() + ":" + password_hash.hex()


def verify_password(password, stored_hash):
    """Check whether a password matches its stored hash."""

    try:
        salt_hex, original_hash = stored_hash.split(":")
        salt = bytes.fromhex(salt_hex)

        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            600000
        )

        return secrets.compare_digest(
            new_hash.hex(),
            original_hash
        )

    except (ValueError, TypeError, AttributeError):
        return False


# --------------------------------------------------
# ADMINISTRATOR ACCOUNT MANAGEMENT
# --------------------------------------------------

def _get_authorized_admin(connection, admin_user):
    """Verify that the requesting user is an active administrator."""

    if not admin_user or "id" not in admin_user:
        raise PermissionError("Administrator authentication required.")

    admin = connection.execute("""
        SELECT id, username
        FROM users
        WHERE id = ?
          AND role = 'ADMIN'
          AND is_active = 1
          AND account_status = 'APPROVED'
    """, (admin_user["id"],)).fetchone()

    if admin is None:
        raise PermissionError("You are not authorized to manage accounts.")

    # Convert SQLite's tuple into a dictionary.
    return {
        "id": admin[0],
        "username": admin[1]
    }

def _write_admin_audit(
    connection,
    admin_id,
    action,
    target_id,
    details
):
    """Write an administrator action into the audit log."""

    now = datetime.now(timezone.utc).isoformat()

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
        VALUES (?, ?, 'USER', ?, ?, ?, 'SUCCESS')
    """, (
        admin_id,
        action,
        target_id,
        details,
        now
    ))


def get_users(admin_user, account_status=None):
    """Return user accounts for an authorized administrator."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        _get_authorized_admin(connection, admin_user)

        if account_status is None:
            users = connection.execute("""
                SELECT
                    id, username, full_name, role,
                    requested_role, is_active,
                    account_status, created_at
                FROM users
                ORDER BY id
            """).fetchall()
        else:
            users = connection.execute("""
                SELECT
                    id, username, full_name, role,
                    requested_role, is_active,
                    account_status, created_at
                FROM users
                WHERE account_status = ?
                ORDER BY id
            """, (account_status,)).fetchall()

        return [dict(user) for user in users]

    finally:
        connection.close()


def approve_user(admin_user, target_user_id, assigned_role=None):
    """Approve a pending account and assign its actual role."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("BEGIN IMMEDIATE")

        admin = _get_authorized_admin(connection, admin_user)

        target = connection.execute("""
            SELECT id, username, requested_role, account_status
            FROM users
            WHERE id = ?
        """, (target_user_id,)).fetchone()

        if target is None:
            raise ValueError("User account not found.")

        if target[3] != "PENDING":
            raise ValueError("Only pending accounts can be approved.")

        role = assigned_role or target[2]

        if role not in ALLOWED_ROLES:
            raise ValueError("Invalid assigned role.")

        now = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            UPDATE users
            SET role = ?,
                is_active = 1,
                account_status = 'APPROVED',
                approved_by = ?,
                approved_at = ?
            WHERE id = ?
        """, (role, admin["id"], now, target_user_id))

        _write_admin_audit(
            connection,
            admin["id"],
            "USER_APPROVED",
            target_user_id,
            f"Approved {target[1]} and assigned role {role}"
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def reject_user(admin_user, target_user_id):
    """Reject a pending registration."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("BEGIN IMMEDIATE")

        admin = _get_authorized_admin(connection, admin_user)

        target = connection.execute("""
            SELECT username, account_status
            FROM users
            WHERE id = ?
        """, (target_user_id,)).fetchone()

        if target is None:
            raise ValueError("User account not found.")

        if target[1] != "PENDING":
            raise ValueError("Only pending accounts can be rejected.")

        connection.execute("""
            UPDATE users
            SET account_status = 'REJECTED',
                is_active = 0
            WHERE id = ?
        """, (target_user_id,))

        _write_admin_audit(
            connection,
            admin["id"],
            "USER_REJECTED",
            target_user_id,
            f"Rejected registration for {target[0]}"
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def change_user_role(admin_user, target_user_id, new_role):
    """Change an existing user's assigned role."""

    if new_role not in ALLOWED_ROLES:
        raise ValueError("Invalid user role.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("BEGIN IMMEDIATE")

        admin = _get_authorized_admin(connection, admin_user)

        target = connection.execute("""
            SELECT username, role, is_active, account_status
            FROM users
            WHERE id = ?
        """, (target_user_id,)).fetchone()

        if target is None:
            raise ValueError("User account not found.")

        old_role = target[1]

        if target[3] != "APPROVED" or target[2] != 1:
            raise ValueError("Only active approved accounts can be changed.")

        if old_role == "ADMIN" and new_role != "ADMIN":
            admin_count = connection.execute("""
                SELECT COUNT(*)
                FROM users
                WHERE role = 'ADMIN'
                  AND is_active = 1
                  AND account_status = 'APPROVED'
            """).fetchone()[0]

            if admin_count <= 1:
                raise ValueError("Cannot demote the last active administrator.")

        connection.execute("""
            UPDATE users
            SET role = ?
            WHERE id = ?
        """, (new_role, target_user_id))

        _write_admin_audit(
            connection,
            admin["id"],
            "USER_ROLE_CHANGED",
            target_user_id,
            f"Changed {target[0]} role from {old_role} to {new_role}"
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def set_user_active(admin_user, target_user_id, active):
    """Deactivate or reactivate an existing account."""

    if not isinstance(active, bool):
        raise ValueError("Active must be True or False.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("BEGIN IMMEDIATE")

        admin = _get_authorized_admin(connection, admin_user)

        target = connection.execute("""
            SELECT username, role, is_active, account_status
            FROM users
            WHERE id = ?
        """, (target_user_id,)).fetchone()

        if target is None:
            raise ValueError("User account not found.")

        if target[3] == "PENDING" or target[3] == "REJECTED":
            raise ValueError("Pending or rejected accounts cannot be toggled.")

        if target[3] == "DEACTIVATED" and active:
            # Only previously approved accounts can be reactivated.
            connection.execute("""
                UPDATE users
                SET is_active = 1,
                    account_status = 'APPROVED'
                WHERE id = ?
            """, (target_user_id,))

        elif target[3] == "APPROVED" and not active:
            if target[1] == "ADMIN":
                admin_count = connection.execute("""
                    SELECT COUNT(*)
                    FROM users
                    WHERE role = 'ADMIN'
                      AND is_active = 1
                      AND account_status = 'APPROVED'
                """).fetchone()[0]

                if admin_count <= 1:
                    raise ValueError(
                        "Cannot deactivate the last active administrator."
                    )

            connection.execute("""
                UPDATE users
                SET is_active = 0,
                    account_status = 'DEACTIVATED'
                WHERE id = ?
            """, (target_user_id,))

        elif target[2] == int(active):
            connection.commit()
            return True

        else:
            raise ValueError("Account is not in a valid state for this action.")

        action = "USER_REACTIVATED" if active else "USER_DEACTIVATED"

        _write_admin_audit(
            connection,
            admin["id"],
            action,
            target_user_id,
            f"{action}: {target[0]}"
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
