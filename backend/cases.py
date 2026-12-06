
import sqlite3
from datetime import datetime, timezone

from backend.database import DATABASE_PATH
from backend.auth import has_permission


def get_active_user(connection, authenticated_user):
    """Confirm that the authenticated user still exists and is active."""

    if authenticated_user is None:
        raise PermissionError("Login required.")

    user = connection.execute("""
        SELECT id, username, role
        FROM users
        WHERE id = ? AND username = ? AND is_active = 1
    """, (
        authenticated_user["id"],
        authenticated_user["username"]
    )).fetchone()

    if user is None:
        raise PermissionError("Active authenticated user not found.")

    return {
        "id": user[0],
        "username": user[1],
        "role": user[2]
    }


def create_case(case_number, title, details, authenticated_user):
    """Create a case and record its creation in the audit log."""

    if not case_number or not case_number.strip():
        raise ValueError("Case number is required.")

    if not title or not title.strip():
        raise ValueError("Case title is required.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if not has_permission(user, "manage_cases"):
            raise PermissionError(
                "You do not have permission to create cases."
            )

        now = datetime.now(timezone.utc).isoformat()

        cursor = connection.execute("""
            INSERT INTO cases (
                case_number,
                title,
                details,
                status,
                created_by,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, 'OPEN', ?, ?, ?)
        """, (
            case_number.strip(),
            title.strip(),
            details.strip() if details else None,
            user["id"],
            now,
            now
        ))

        case_id = cursor.lastrowid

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
            user["id"],
            "CASE_CREATED",
            "CASE",
            case_id,
            f"Created case {case_number.strip()}",
            now,
            "SUCCESS"
        ))

        connection.commit()

        return case_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_all_cases(authenticated_user):
    """Retrieve all cases for users with case-management permission."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        user = get_active_user(connection, authenticated_user)

        if not has_permission(user, "manage_cases"):
            raise PermissionError(
                "You do not have permission to view case management records."
            )

        cases = connection.execute("""
            SELECT
                cases.id,
                cases.case_number,
                cases.title,
                cases.details,
                cases.status,
                users.username,
                cases.created_at,
                cases.updated_at
            FROM cases
            JOIN users ON cases.created_by = users.id
            ORDER BY cases.created_at DESC
        """).fetchall()

        return cases

    finally:
        connection.close()

    
def update_case_status(case_number, new_status, authenticated_user):
    """Update a case status and record the change in the audit log."""

    allowed_statuses = {
        "OPEN",
        "UNDER INVESTIGATION",
        "PENDING REVIEW",
        "CLOSED",
        "ARCHIVED"
    }

    if new_status not in allowed_statuses:
        raise ValueError("Invalid case status.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if not has_permission(user, "manage_cases"):
            raise PermissionError(
                "You do not have permission to update cases."
            )

        case = connection.execute("""
            SELECT id, status
            FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        case_id, old_status = case

        now = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            UPDATE cases
            SET status = ?, updated_at = ?
            WHERE id = ?
        """, (new_status, now, case_id))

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
            user["id"],
            "CASE_STATUS_UPDATED",
            "CASE",
            case_id,
            f"Case {case_number}: {old_status} -> {new_status}",
            now,
            "SUCCESS"
        ))

        connection.commit()

        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_case_activity(case_number, authenticated_user):
    """Retrieve the audit history for a specific case."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        user = get_active_user(connection, authenticated_user)

        can_manage = has_permission(user, "manage_cases")
        can_review = has_permission(user, "review_records")

        if not (can_manage or can_review):
            raise PermissionError(
                "You do not have permission to view case activity."
            )

        case = connection.execute("""
            SELECT id
            FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        case_id = case[0]

        activity = connection.execute("""
            SELECT
                users.username,
                audit_logs.action,
                audit_logs.details,
                audit_logs.timestamp,
                audit_logs.outcome
            FROM audit_logs
            JOIN users
                ON audit_logs.user_id = users.id
            WHERE audit_logs.resource_type = 'CASE'
              AND audit_logs.reource_id = ?
            ORDER BY audit_logs.id DESC
        """, (case_id,)).fetchall()

        return activity

    finally:
        connection.close()


def assign_user_to_case(
    case_number,
    assigned_username,
    assignment_role,
    authenticated_user
):
    """Allow an administrator to assign an approved user to a case."""

    allowed_roles = {
        "INVESTIGATOR",
        "FORENSIC EXAMINER",
        "PROSECUTOR"
    }

    if assignment_role not in allowed_roles:
        raise ValueError("Invalid case assignment role.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        admin = get_active_user(connection, authenticated_user)

        if admin["role"] != "ADMIN" or not has_permission(
            admin, "manage_users"
        ):
            raise PermissionError(
                "Only administrators can assign users to cases."
            )

        case = connection.execute("""
            SELECT id
            FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        assigned_user = connection.execute("""
            SELECT id, username, role
            FROM users
            WHERE username = ?
              AND is_active = 1
              AND account_status = 'APPROVED'
        """, (assigned_username,)).fetchone()

        if assigned_user is None:
            raise ValueError(
                "Assigned user does not exist or is not approved and active."
            )

        if assigned_user[2] != assignment_role:
            raise ValueError(
                "The user's registered role does not match the assignment role."
            )

        now = datetime.now(timezone.utc).isoformat()

        existing_assignment = connection.execute("""
           SELECT id, status
           FROM case_assignments
           WHERE case_id = ?
            AND user_id = ?
            AND assignment_role = ?
        """, (
           case[0],
           assigned_user[0],
           assignment_role
        )).fetchone()

        if existing_assignment:
           assignment_id = existing_assignment[0]

           if existing_assignment[1] == "ACTIVE":
             raise ValueError(
               "This user is already actively assigned to this case "
               "with this role."
        )

           connection.execute("""
             UPDATE case_assignments
             SET status = 'ACTIVE',
               assigned_by = ?,
               assigned_at = ?
             WHERE id = ?
          """, (
             admin["id"],
             now,
             assignment_id
          ))

           audit_action = "USER_REASSIGNED_TO_CASE"

        else:
            connection.execute("""
               INSERT INTO case_assignments (
                  case_id,
                  user_id,
                  assigned_by,
                  assignment_role,
                  assigned_at,
                  status
               )
                VALUES (?, ?, ?, ?, ?, 'ACTIVE')
            """, (
                case[0],
                assigned_user[0],
                admin["id"],
                assignment_role,
                now
            ))
 
            assignment_id = connection.execute(
               "SELECT last_insert_rowid()"
            ).fetchone()[0]

            audit_action = "USER_ASSIGNED_TO_CASE"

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
            admin["id"],
            audit_action,
            "CASE_ASSIGNMENT",
            assignment_id,
            f"Assigned {assigned_username} to {case_number} as {assignment_role}",
            now,
            "SUCCESS"
        ))
        
        connection.commit()

        return assignment_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_case_assignments(case_number, authenticated_user):
    """Retrieve assignments for a case. Administrator access only."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        admin = get_active_user(connection, authenticated_user)

        if admin["role"] != "ADMIN" or not has_permission(
            admin, "manage_users"
        ):
            raise PermissionError(
                "Only administrators can view case assignments."
            )

        assignments = connection.execute("""
            SELECT
                case_assignments.id,
                users.username,
                users.full_name,
                case_assignments.assignment_role,
                case_assignments.assigned_at,
                case_assignments.status
            FROM case_assignments
            JOIN cases
                ON case_assignments.case_id = cases.id
            JOIN users
                ON case_assignments.user_id = users.id
            WHERE cases.case_number = ?
            ORDER BY case_assignments.assigned_at DESC
        """, (case_number,)).fetchall()

        return assignments

    finally:
        connection.close()



