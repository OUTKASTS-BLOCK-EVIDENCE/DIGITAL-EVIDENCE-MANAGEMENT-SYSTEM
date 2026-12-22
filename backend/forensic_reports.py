import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from backend.auth import has_permission
from backend.audit import record_audit_event
from backend.cases import get_active_user
from uuid import uuid4


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"


def get_assigned_examiner(connection, authenticated_user, case_id):
    """Verify that the user is an active examiner assigned to the case."""

    user = get_active_user(connection, authenticated_user)

    if user["role"] not in ("ADMOIN", "FORENSIC EXAMINER"):
        raise PermissionError(
            "Only administrators and forensic examiners can conduct examinations."
        )

    if not has_permission(user, "analyse_evidence"):
        raise PermissionError(
            "You do not have permission to analyse evidence."
        )
    

    assignment = connection.execute("""
        SELECT id
        FROM case_assignments
        WHERE case_id = ?
          AND user_id = ?
          AND assignment_role = 'FORENSIC EXAMINER'
          AND status = 'ACTIVE'
    """, (case_id, user["id"])).fetchone()

    if assignment is None:
        raise PermissionError(
            "You are not actively assigned as a forensic examiner "
            "to this case."
        )

    return user


def get_assigned_forensic_cases(authenticated_user):
    """Retrieve cases assigned to the active forensic examiner."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can view assigned cases."
            )

        if not has_permission(user, "analyse_evidence"):
            raise PermissionError(
                "You do not have permission to analyse evidence."
            )

        return connection.execute("""
            SELECT DISTINCT
                cases.case_number,
                cases.title
            FROM cases
            JOIN case_assignments
                ON cases.id = case_assignments.case_id
            WHERE case_assignments.user_id = ?
              AND case_assignments.assignment_role = 'FORENSIC EXAMINER'
              AND case_assignments.status = 'ACTIVE'
            ORDER BY cases.case_number
        """, (user["id"],)).fetchall()

    finally:
        connection.close()


def get_evidence_for_case(case_number, authenticated_user):
    """Retrieve evidence belonging to a case assigned to the examiner."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        case = connection.execute("""
            SELECT id
            FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        get_assigned_examiner(
            connection,
            authenticated_user,
            case[0]
        )

        return connection.execute("""
            SELECT evidence_number, original_filename
            FROM evidence
            WHERE case_id = ?
              AND status = 'REGISTERED'
            ORDER BY evidence_number
        """, (case[0],)).fetchall()

    finally:
        connection.close()


def create_examination(
    case_number,
    evidence_number,
    examination_title,
    examination_scope,
    objective,
    methods,
    tools_used,
    procedure,
    authenticated_user
):
    """Create a forensic examination for assigned evidence."""

    required_fields = {
        "Examination title": examination_title,
        "Examination scope": examination_scope,
        "Objective": objective,
        "Methods": methods,
        "Tools used": tools_used,
        "Procedure": procedure
    }

    for field_name, value in required_fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} cannot be empty.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        # Confirm that the case exists and retrieve its ID.
        case = connection.execute("""
            SELECT id
            FROM cases
            WHERE case_number = ?
        """, (case_number,)).fetchone()

        if case is None:
            raise ValueError("Case not found.")

        case_id = case[0]

        # Verify examiner identity and active case assignment.
        examiner = get_assigned_examiner(
            connection,
            authenticated_user,
            case_id
        )

        # Confirm that the evidence belongs to this case.
        evidence = connection.execute("""
            SELECT id
            FROM evidence
            WHERE evidence_number = ?
              AND case_id = ?
        """, (evidence_number, case_id)).fetchone()

        if evidence is None:
            raise ValueError(
                "Evidence not found in the specified case."
            )

        now = datetime.now(timezone.utc).isoformat()

        # Create the examination.
        connection.execute("""
            INSERT INTO examinations (
                evidence_id,
                examiner_id,
                examination_title,
                examination_scope,
                objective,
                methods,
                tools_used,
                procedure,
                started_at,
                created_at,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IN_PROGRESS')
        """, (
            evidence[0],
            examiner["id"],
            examination_title.strip(),
            examination_scope.strip(),
            objective.strip(),
            methods.strip(),
            tools_used.strip(),
            procedure.strip(),
            now,
            now
        ))

        examination_id = connection.execute(
            "SELECT last_insert_rowid()"
        ).fetchone()[0]

        # Record the action in the audit log.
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
            examiner["id"],
            "FORENSIC_EXAMINATION_CREATED",
            "EXAMINATION",
            examination_id,
            f"Created examination for evidence {evidence_number} "
            f"in case {case_number}.",
            now,
            "SUCCESS"
        ))

        connection.commit()

        return examination_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_examinations(authenticated_user):
    """Retrieve examinations the authenticated user is authorised to view."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] == "ADMIN":
            if not has_permission(user, "analyse_evidence"):
                raise PermissionError(
                    "You do not have permission to view examinations."
                )

            query = """
                SELECT
                    examinations.id,
                    cases.case_number,
                    evidence.evidence_number,
                    examinations.examination_title,
                    users.username,
                    examinations.status,
                    examinations.created_at
                FROM examinations
                JOIN evidence
                    ON examinations.evidence_id = evidence.id
                JOIN cases
                    ON evidence.case_id = cases.id
                JOIN users
                    ON examinations.examiner_id = users.id
                ORDER BY examinations.created_at DESC
            """
            return connection.execute(query).fetchall()

        if user["role"] == "FORENSIC EXAMINER":
            if not has_permission(user, "analyse_evidence"):
                raise PermissionError(
                    "You do not have permission to view examinations."
                )

            query = """
                SELECT
                    examinations.id,
                    cases.case_number,
                    evidence.evidence_number,
                    examinations.examination_title,
                    users.username,
                    examinations.status,
                    examinations.created_at
                FROM examinations
                JOIN evidence
                    ON examinations.evidence_id = evidence.id
                JOIN cases
                    ON evidence.case_id = cases.id
                JOIN users
                    ON examinations.examiner_id = users.id
                JOIN case_assignments
                    ON case_assignments.case_id = cases.id
                WHERE case_assignments.user_id = ?
                  AND case_assignments.assignment_role = 'FORENSIC EXAMINER'
                  AND case_assignments.status = 'ACTIVE'
                ORDER BY examinations.created_at DESC
            """
            return connection.execute(
                query, (user["id"],)
            ).fetchall()

        if user["role"] == "PROSECUTOR":
            if not has_permission(user, "review_forensic_reports"):
                raise PermissionError(
                    "You do not have permission to review forensic reports."
                )

            query = """
                SELECT
                    examinations.id,
                    cases.case_number,
                    evidence.evidence_number,
                    examinations.examination_title,
                    users.username,
                    examinations.status,
                    examinations.created_at
                FROM examinations
                JOIN evidence
                    ON examinations.evidence_id = evidence.id
                JOIN cases
                    ON evidence.case_id = cases.id
                JOIN users
                    ON examinations.examiner_id = users.id
                JOIN forensic_reports
                    ON forensic_reports.examination_id = examinations.id
                JOIN case_assignments
                    ON case_assignments.case_id = cases.id
                WHERE case_assignments.user_id = ?
                  AND case_assignments.assignment_role = 'PROSECUTOR'
                  AND case_assignments.status = 'ACTIVE'
                  AND forensic_reports.status IN (
                      'SUBMITTED',
                      'UNDER_REVIEW',
                      'REVISION_REQUESTED',
                      'APPROVED',
                      'FINAL'
                  )
                ORDER BY examinations.created_at DESC
            """
            return connection.execute(
                query, (user["id"],)
            ).fetchall()

        raise PermissionError(
            "Your role does not have access to forensic examinations."
        )

    finally:
        connection.close()


def get_reportable_examinations(authenticated_user):
    """Retrieve completed examinations eligible for report creation."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only forensic examiners can generate forensic reports."
            )

        if not has_permission(user, "submit_forensic_reports"):
            raise PermissionError(
                "You do not have permission to generate forensic reports."
            )

        query = """
            SELECT
                examinations.id,
                cases.case_number,
                evidence.evidence_number,
                examinations.examination_title,
                users.username,
                examinations.status,
                examinations.created_at
            FROM examinations
            JOIN evidence
                ON examinations.evidence_id = evidence.id
            JOIN cases
                ON evidence.case_id = cases.id
            JOIN users
                ON examinations.examiner_id = users.id
            WHERE examinations.examiner_id = ?
              AND examinations.status = 'COMPLETED'

              AND EXISTS (
                  SELECT 1
                  FROM examination_findings
                  WHERE examination_findings.examination_id = examinations.id
              )

              AND NOT EXISTS (
                  SELECT 1
                  FROM forensic_reports
                  WHERE forensic_reports.examination_id = examinations.id
              )

            ORDER BY examinations.created_at DESC
        """

        return connection.execute(
            query, (user["id"],)
        ).fetchall()

    finally:
        connection.close()


def add_examination_finding(
    examination_id,
    finding_title,
    finding_details,
    authenticated_user
):
    """Record a finding for an examiner's active examination."""

    if not isinstance(finding_title, str) or not finding_title.strip():
        raise ValueError("Finding title cannot be empty.")

    if not isinstance(finding_details, str) or not finding_details.strip():
        raise ValueError("Finding details cannot be empty.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can record findings."
            )

        if not has_permission(user, "analyse_evidence"):
            raise PermissionError(
                "You do not have permission to analyse evidence."
            )

        examination = connection.execute("""
            SELECT examiner_id, status
            FROM examinations
            WHERE id = ?
        """, (examination_id,)).fetchone()

        if examination is None:
            raise ValueError("Examination not found.")

        if examination[0] != user["id"]:
            raise PermissionError(
                "You can only record findings for your own examinations."
            )

        if examination[1] != "IN_PROGRESS":
            raise ValueError(
                "Findings can only be added to examinations in progress."
            )

        now = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            INSERT INTO examination_findings (
                examination_id,
                finding_title,
                finding_details,
                created_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            examination_id,
            finding_title.strip(),
            finding_details.strip(),
            now
        ))

        finding_id = connection.execute(
            "SELECT last_insert_rowid()"
        ).fetchone()[0]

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
            "FORENSIC_FINDING_RECORDED",
            "EXAMINATION_FINDING",
            finding_id,
            f"Recorded finding for examination {examination_id}.",
            now,
            "SUCCESS"
        ))

        connection.commit()

        return finding_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_court_examination_findings(examination_id, authenticated_user):
    """Retrieve examination findings for authorized court preparation."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if not has_permission(user, "prepare_court_documents"):
            raise PermissionError(
                "You do not have permission to prepare court documents."
            )

        examination = connection.execute("""
            SELECT
                examinations.id,
                evidence.case_id
            FROM examinations
            JOIN evidence
                ON examinations.evidence_id = evidence.id
            WHERE examinations.id = ?
        """, (examination_id,)).fetchone()

        if examination is None:
            raise ValueError("Examination not found.")

        case_id = examination[1]

        if user["role"] == "PROSECUTOR":
            assignment = connection.execute("""
                SELECT id
                FROM case_assignments
                WHERE case_id = ?
                  AND user_id = ?
                  AND assignment_role = 'PROSECUTOR'
                  AND status = 'ACTIVE'
            """, (case_id, user["id"])).fetchone()

            if assignment is None:
                raise PermissionError(
                    "You are not actively assigned to this case."
                )

        elif user["role"] != "ADMIN":
            raise PermissionError(
                "Your role cannot access court examination findings."
            )

        findings = connection.execute("""
            SELECT
                id,
                finding_title,
                finding_details,
                created_at
            FROM examination_findings
            WHERE examination_id = ?
            ORDER BY id ASC
        """, (examination_id,)).fetchall()

        return findings

    finally:
        connection.close()


def get_examination_findings(examination_id, authenticated_user):
    """Retrieve findings belonging to an examiner's own examination."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can retrieve these findings."
            )

        if not has_permission(user, "analyse_evidence"):
            raise PermissionError(
                "You do not have permission to analyse evidence."
            )

        examination = connection.execute("""
            SELECT examiner_id
            FROM examinations
            WHERE id = ?
        """, (examination_id,)).fetchone()

        if examination is None:
            raise ValueError("Examination not found.")

        if examination[0] != user["id"]:
            raise PermissionError(
                "You can only retrieve findings from your own examinations."
            )

        findings = connection.execute("""
            SELECT
                id,
                finding_title,
                finding_details,
                created_at
            FROM examination_findings
            WHERE examination_id = ?
            ORDER BY id ASC
        """, (examination_id,)).fetchall()

        return findings

    finally:
        connection.close()


def create_forensic_report(
    examination_id,
    findings_summary,
    limitations,
    conclusion,
    authenticated_user
):
    """Create the first draft version of a forensic report."""

    required_fields = {
        "Findings summary": findings_summary,
        "Limitations": limitations,
        "Conclusion": conclusion
    }

    for field_name, value in required_fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} cannot be empty.")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can create forensic reports."
            )

        if not has_permission(user, "submit_forensic_reports"):
            raise PermissionError(
                "You do not have permission to create forensic reports."
            )

        # Confirm the examination exists and belongs to this examiner.
        examination = connection.execute("""
            SELECT examiner_id, status
            FROM examinations
            WHERE id = ?
        """, (examination_id,)).fetchone()

        if examination is None:
            raise ValueError("Examination not found.")

        if examination[0] != user["id"]:
            raise PermissionError(
                "You can only create reports for your own examinations."
            )

        # Prevent duplicate reports for the same examination.
        existing_report = connection.execute("""
            SELECT id, report_reference, status
            FROM forensic_reports
            WHERE examination_id = ?
        """, (examination_id,)).fetchone()

        if existing_report:
          raise ValueError(
           f"This examination already has a forensic report: "
           f"{existing_report[1]} (Status: {existing_report[2]}). "
           "Use the report revision workflow if changes are required."

          )
        
        if examination[1] != "COMPLETED":
           raise ValueError(
           "Only completed examinations can have forensic reports."
         )
        # Ensure the examination has at least one recorded finding.
        finding_count = connection.execute("""
            SELECT COUNT(*)
            FROM examination_findings
            WHERE examination_id = ?
        """, (examination_id,)).fetchone()[0]

        if finding_count == 0:
            raise ValueError(
                "Record at least one examination finding before "
                "creating a forensic report."
            )

        now = datetime.now(timezone.utc).isoformat()
        report_reference = f"FR-{datetime.now(timezone.utc).year}-{uuid4().hex[:8].upper()}"

        # Create the report record.
        connection.execute("""
            INSERT INTO forensic_reports (
                report_reference,
                examination_id,
                author_id,
                status,
                current_version,
                created_at
            )
            VALUES (?, ?, ?, 'DRAFT', 1, ?)
        """, (
            report_reference,
            examination_id,
            user["id"],
            now
        ))

        report_id = connection.execute(
            "SELECT last_insert_rowid()"
        ).fetchone()[0]

        # Create its first content version.
        connection.execute("""
            INSERT INTO forensic_report_versions (
                report_id,
                version_number,
                findings_summary,
                limitations,
                conclusion,
                created_at
            )
            VALUES (?, 1, ?, ?, ?, ?)
        """, (
            report_id,
            findings_summary.strip(),
            limitations.strip(),
            conclusion.strip(),
            now
        ))

        # Record the action in the audit log.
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
            "FORENSIC_REPORT_CREATED",
            "FORENSIC_REPORT",
            report_id,
            f"Created draft report {report_reference} "
            f"for examination {examination_id}.",
            now,
            "SUCCESS"
        ))

        connection.commit()

        return {
            "report_id": report_id,
            "report_reference": report_reference,
            "status": "DRAFT",
            "version": 1
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def complete_examination(examination_id, authenticated_user):
    """Mark an examiner's examination as completed."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can complete examinations."
            )

        if not has_permission(user, "analyse_evidence"):
            raise PermissionError(
                "You do not have permission to analyse evidence."
            )

        examination = connection.execute("""
            SELECT examiner_id, status
            FROM examinations
            WHERE id = ?
        """, (examination_id,)).fetchone()

        if examination is None:
            raise ValueError("Examination not found.")

        if examination[0] != user["id"]:
            raise PermissionError(
                "You can only complete your own examinations."
            )

        if examination[1] != "IN_PROGRESS":
            raise ValueError(
                "Only examinations in progress can be completed."
            )

        finding_count = connection.execute("""
            SELECT COUNT(*)
            FROM examination_findings
            WHERE examination_id = ?
        """, (examination_id,)).fetchone()[0]

        if finding_count == 0:
            raise ValueError(
                "An examination must have at least one finding."
            )

        now = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            UPDATE examinations
            SET status = 'COMPLETED',
                completed_at = ?
            WHERE id = ?
        """, (now, examination_id))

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
            "FORENSIC_EXAMINATION_COMPLETED",
            "EXAMINATION",
            examination_id,
            f"Completed forensic examination {examination_id}.",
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


def submit_forensic_report(report_id, authenticated_user):
    """Submit a completed examination's draft report for review."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")

        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only administrators and forensic examiners can submit forensic reports."
            )

        if not has_permission(user, "submit_forensic_reports"):
            raise PermissionError(
                "You do not have permission to submit forensic reports."
            )

        report = connection.execute("""
            SELECT
                forensic_reports.author_id,
                forensic_reports.status,
                forensic_reports.report_reference,
                examinations.status
            FROM forensic_reports
            JOIN examinations
                ON forensic_reports.examination_id = examinations.id
            WHERE forensic_reports.id = ?
        """, (report_id,)).fetchone()

        if report is None:
            raise ValueError("Forensic report not found.")

        author_id, report_status, report_reference, examination_status = report

        if author_id != user["id"]:
            raise PermissionError(
                "You can only submit reports that you authored."
            )

        if report_status != "DRAFT":
            raise ValueError(
                "Only draft reports can be submitted."
            )

        if examination_status != "COMPLETED":
            raise ValueError(
                "The examination must be completed before submitting its report."
            )
        # Verify that the case has an active assigned prosecutor.
        prosecutor_assignment = connection.execute("""
          SELECT 1
          FROM forensic_reports fr

          JOIN examinations e
            ON fr.examination_id = e.id

          JOIN evidence ev
            ON e.evidence_id = ev.id

          JOIN case_assignments ca
            ON ev.case_id = ca.case_id

          JOIN users assigned_prosecutor
            ON ca.user_id = assigned_prosecutor.id

          WHERE fr.id = ?
            AND ca.assignment_role = 'PROSECUTOR'
            AND ca.status = 'ACTIVE'
            AND assigned_prosecutor.is_active = 1
            AND assigned_prosecutor.role = 'PROSECUTOR'

          LIMIT 1
        """, (report_id,)).fetchone()

        if prosecutor_assignment is None:
           raise ValueError(
             "Cannot submit this report. No active prosecutor "
             "is assigned to the case."
           )

        # Retrieve the current report version.
        version = connection.execute("""
            SELECT id
            FROM forensic_report_versions
            WHERE report_id = ?
              AND version_number = (
                  SELECT current_version
                  FROM forensic_reports
                  WHERE id = ?
              )
        """, (report_id, report_id)).fetchone()

        if version is None:
            raise ValueError("Current report version not found.")

        now = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            UPDATE forensic_report_versions
            SET submitted_at = ?
            WHERE id = ?
        """, (now, version[0]))

        connection.execute("""
            UPDATE forensic_reports
            SET status = 'SUBMITTED',
                submitted_at = ?
            WHERE id = ?
        """, (now, report_id))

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
            "FORENSIC_REPORT_SUBMITTED",
            "FORENSIC_REPORT",
            report_id,
            f"Submitted report {report_reference} for prosecutor review.",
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


def get_submitted_reports(authenticated_user):
    """Retrieve submitted forensic reports assigned to the prosecutor."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)
        print("DEBUG USER ROLE:", repr(user["role"]))

        if user["role"] not in ("ADMIN", "PROSECUTOR"):
            raise PermissionError(
                "Only administrators and prosecutors can access submitted forensic reports."
            )

        if not has_permission(user, "review_forensic_reports"):
            raise PermissionError(
                "You do not have permission to review forensic reports."
            )

        reports = connection.execute(
            """
            SELECT
                forensic_reports.id,
                forensic_reports.report_reference,
                cases.case_number,
                cases.title,
                evidence.evidence_number,
                users.username,
                forensic_reports.status,
                forensic_reports.current_version,
                forensic_reports.submitted_at
            FROM forensic_reports

            JOIN examinations
                ON forensic_reports.examination_id = examinations.id

            JOIN evidence
                ON examinations.evidence_id = evidence.id

            JOIN cases
                ON evidence.case_id = cases.id

            JOIN users
                ON forensic_reports.author_id = users.id

            LEFT JOIN case_assignments
                ON case_assignments.case_id = cases.id
                AND case_assignments.user_id = ?
                AND case_assignments.assignment_role = 'PROSECUTOR'
                AND case_assignments.status = 'ACTIVE'

            WHERE (
                ? = 'ADMIN'
                OR case_assignments.user_id IS NOT NULL
             )
            AND forensic_reports.status IN (
                'SUBMITTED',
                'UNDER_REVIEW'
             
              )

            ORDER BY forensic_reports.submitted_at ASC
        """,
            (user["id"], user["role"]),
        ).fetchall()

        return reports

    finally:
        connection.close()


def get_reviewed_reports(authenticated_user):
    """Retrieve reviewed forensic reports assigned to the prosecutor."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "PROSECUTOR"):
            raise PermissionError(
                "Only administrators and prosecutors can access reviewed forensic reports."
            )

        if not has_permission(user, "review_forensic_reports"):
            raise PermissionError(
                "You do not have permission to view reviewed reports."
            )

        reports = connection.execute("""
            SELECT
                forensic_reports.id,
                forensic_reports.report_reference,
                cases.case_number,
                cases.title,
                evidence.evidence_number,
                users.username,
                forensic_reports.status,
                forensic_reports.current_version,
                forensic_reports.submitted_at
            FROM forensic_reports

            JOIN examinations
                ON forensic_reports.examination_id = examinations.id

            JOIN evidence
                ON examinations.evidence_id = evidence.id

            JOIN cases
                ON evidence.case_id = cases.id

            JOIN users
                ON forensic_reports.author_id = users.id

            JOIN case_assignments
                ON case_assignments.case_id = cases.id

            WHERE case_assignments.user_id = ?
              AND case_assignments.assignment_role = 'PROSECUTOR'
              AND case_assignments.status = 'ACTIVE'
              AND forensic_reports.status IN (
                  'APPROVED',
                  'REVISION_REQUESTED'
              )

            ORDER BY forensic_reports.id DESC
        """, (user["id"],)).fetchall()

        return reports

    finally:
        connection.close()

def get_report_review_history(report_id, authenticated_user):
    """Retrieve the review history of a report for its assigned prosecutor."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "PROSECUTOR"):
            raise PermissionError(
                "Only administrators and prosecutors can access report review history."
            )

        if not has_permission(user, "review_forensic_reports"):
            raise PermissionError(
                "You do not have permission to access review history."
            )

        report = connection.execute("""
            SELECT
                forensic_reports.id,
                evidence.case_id
            FROM forensic_reports
            JOIN examinations
                ON forensic_reports.examination_id = examinations.id
            JOIN evidence
                ON examinations.evidence_id = evidence.id
            WHERE forensic_reports.id = ?
        """, (report_id,)).fetchone()

        if report is None:
            raise ValueError("Forensic report not found.")

        assignment = connection.execute("""
            SELECT id
            FROM case_assignments
            WHERE case_id = ?
              AND user_id = ?
              AND assignment_role = 'PROSECUTOR'
              AND status = 'ACTIVE'
        """, (report["case_id"], user["id"])).fetchone()

        if assignment is None:
            raise PermissionError(
                "You are not assigned to this case."
            )

        reviews = connection.execute("""
            SELECT
                forensic_report_versions.version_number,
                users.username AS prosecutor,
                report_reviews.decision,
                report_reviews.comments,
                report_reviews.reviewed_at
            FROM report_reviews
            JOIN forensic_report_versions
                ON report_reviews.report_version_id =
                   forensic_report_versions.id
            JOIN users
                ON report_reviews.prosecutor_id = users.id
            WHERE forensic_report_versions.report_id = ?
            ORDER BY report_reviews.reviewed_at DESC
        """, (report_id,)).fetchall()

        return [dict(review) for review in reviews]

    finally:
        connection.close()


def get_forensic_report(report_id, authenticated_user):
    """Retrieve a forensic report and its current version."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        report = connection.execute("""
            SELECT
                forensic_reports.id,
                forensic_reports.report_reference,
                forensic_reports.status,
                forensic_reports.current_version,
                forensic_reports.created_at,
                forensic_reports.author_id,
                users.username,
                examinations.examination_title,
                examinations.status,
                evidence.evidence_number,
                cases.case_number,
                cases.title
            FROM forensic_reports

            JOIN examinations
                ON forensic_reports.examination_id = examinations.id

            JOIN users
                ON forensic_reports.author_id = users.id

            JOIN evidence
                ON examinations.evidence_id = evidence.id

            JOIN cases
                ON evidence.case_id = cases.id

            WHERE forensic_reports.id = ?
        """, (report_id,)).fetchone()

        if report is None:
            raise ValueError("Forensic report not found.")

        # Allow the report author or an assigned prosecutor to view it.
        if user["id"] != report[5]:

            if user["role"] != "PROSECUTOR":
                raise PermissionError(
                    "You are not authorised to view this report."
                )

            assignment = connection.execute("""
                SELECT id
                FROM case_assignments
                WHERE case_id = (
                    SELECT evidence.case_id
                    FROM examinations
                    JOIN evidence
                        ON examinations.evidence_id = evidence.id
                    WHERE examinations.id = (
                        SELECT examination_id
                        FROM forensic_reports
                        WHERE id = ?
                    )
                )
                AND user_id = ?
                AND assignment_role = 'PROSECUTOR'
                AND status = 'ACTIVE'
            """, (report_id, user["id"])).fetchone()

            if assignment is None:
                raise PermissionError(
                    "You are not assigned to this case."
                )

        version = connection.execute("""
            SELECT
                version_number,
                findings_summary,
                limitations,
                conclusion,
                created_at
            FROM forensic_report_versions
            WHERE report_id = ?
              AND version_number = ?
        """, (report_id, report[3])).fetchone()

        return {
           "report_id": report[0],
           "report_reference": report[1],
           "status": report[2],
           "current_version": report[3],
           "created_at": report[4],
           "examiner": report[6],
           "examination_title": report[7],
           "examination_status": report[8],
           "evidence_number": report[9],
           "case_number": report[10],
           "case_title": report[11],
           "version": version
        }

    finally:
        connection.close()


def review_forensic_report(
    report_id,
    decision,
    comments,
    authenticated_user
):
    """Allow an assigned prosecutor to review a forensic report."""

    if decision not in ("APPROVED", "REVISION_REQUESTED"):
        raise ValueError("Invalid review decision.")

    if not isinstance(comments, str) or not comments.strip():
        raise ValueError("Review comments are required.")

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] != "PROSECUTOR":
            raise PermissionError("Only prosecutors can review forensic reports.")

        if not has_permission(user, "review_forensic_reports"):
            raise PermissionError("You do not have permission to review reports.")

        report = connection.execute("""
            SELECT
                forensic_reports.id,
                forensic_reports.author_id,
                forensic_reports.status,
                forensic_reports.current_version,
                cases.id AS case_id
            FROM forensic_reports

            JOIN users
                ON forensic_reports.author_id = users.id
            JOIN examinations
                ON forensic_reports.examination_id = examinations.id
            JOIN evidence
                ON examinations.evidence_id = evidence.id
            JOIN cases
                ON evidence.case_id = cases.id
            WHERE forensic_reports.id = ?
        """, (report_id,)).fetchone()

        if report is None:
            raise ValueError("Forensic report not found.")

        if report["author_id"] == user["id"]:
            raise PermissionError("You cannot review your own report.")

        if report["status"] not in ("SUBMITTED", "UNDER_REVIEW"):
            raise ValueError("This report is not available for review.")

        assignment = connection.execute("""
            SELECT 1
            FROM case_assignments
            WHERE case_id = ?
              AND user_id = ?
              AND assignment_role = 'PROSECUTOR'
              AND status = 'ACTIVE'
        """, (report["case_id"], user["id"])).fetchone()

        if assignment is None:
            raise PermissionError(
                "You are not assigned as prosecutor to this case."
            )

        reviewed_at = datetime.now(timezone.utc).isoformat()

        version = connection.execute("""
            SELECT id
            FROM forensic_report_versions
            WHERE report_id = ?
              AND version_number = ?
        """, (report_id, report["current_version"])).fetchone()

        if version is None:
            raise ValueError("Current report version not found.")

        connection.execute("""
            INSERT INTO report_reviews (
                report_version_id,
                prosecutor_id,
                decision,
                comments,
                reviewed_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            version["id"],
            user["id"],
            decision,
            comments.strip(),
            reviewed_at
        ))

        connection.execute("""
            UPDATE forensic_reports
            SET status = ?
            WHERE id = ?
        """, (decision, report_id))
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
            "FORENSIC_REPORT_REVIEWED",
            "FORENSIC_REPORT",
            report_id,
            f"Report decision: {decision}",
            reviewed_at,
            "SUCCESS"
        ))

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def revise_forensic_report(
    report_id,
    findings_summary,
    limitations,
    conclusion,
    authenticated_user
):
    """Create a new version of a report requiring revisions."""

    if not all(
        isinstance(value, str) and value.strip()
        for value in (findings_summary, limitations, conclusion)
    ):
        raise ValueError("All report sections are required.")

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] != "FORENSIC EXAMINER":
            raise PermissionError(
                "Only forensic examiners can revise reports."
            )

        if not has_permission(user, "submit_forensic_reports"):
            raise PermissionError(
                "You do not have permission to revise reports."
            )

        report = connection.execute("""
            SELECT id, author_id, status, current_version
            FROM forensic_reports
            WHERE id = ?
        """, (report_id,)).fetchone()

        if report is None:
            raise ValueError("Forensic report not found.")

        if report["author_id"] != user["id"]:
            raise PermissionError(
                "You can only revise your own forensic reports."
            )

        if report["status"] != "REVISION_REQUESTED":
            raise ValueError(
                "This report has not been marked for revision."
            )

        new_version = report["current_version"] + 1
        created_at = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            INSERT INTO forensic_report_versions (
                report_id,
                version_number,
                findings_summary,
                limitations,
                conclusion,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            report_id,
            new_version,
            findings_summary.strip(),
            limitations.strip(),
            conclusion.strip(),
            created_at
        ))

        connection.execute("""
            UPDATE forensic_reports
            SET current_version = ?,
                status = 'DRAFT'
            WHERE id = ?
        """, (new_version, report_id))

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
            "FORENSIC_REPORT_REVISED",
            "FORENSIC_REPORT",
            report_id,
            f"Created report version {new_version}",
            created_at,
            "SUCCESS"
        ))

        connection.commit()

        return {
            "report_id": report_id,
            "version": new_version,
            "status": "DRAFT"
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_report_review_comments(report_id, authenticated_user):
    """Retrieve review comments for a report owned by the examiner."""

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] != "FORENSIC EXAMINER":
            raise PermissionError(
                "Only forensic examiners can view these review comments."
            )

        report = connection.execute("""
            SELECT id
            FROM forensic_reports
            WHERE id = ?
              AND author_id = ?
        """, (report_id, user["id"])).fetchone()

        if report is None:
            raise PermissionError(
                "You are not authorised to access this report."
            )

        reviews = connection.execute("""
            SELECT
                forensic_report_versions.version_number,
                users.username,
                report_reviews.decision,
                report_reviews.comments,
                report_reviews.reviewed_at
            FROM report_reviews
            JOIN forensic_report_versions
                ON report_reviews.report_version_id =
                   forensic_report_versions.id
            JOIN users
                ON report_reviews.prosecutor_id = users.id
            WHERE forensic_report_versions.report_id = ?
            ORDER BY report_reviews.reviewed_at DESC
        """, (report_id,)).fetchall()

        return [dict(review) for review in reviews]

    finally:
        connection.close()


def get_report_for_examination(examination_id, authenticated_user):
    """Retrieve a report belonging to an examiner's examination."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        report = connection.execute("""
            SELECT
                forensic_reports.id,
                forensic_reports.report_reference,
                forensic_reports.status,
                forensic_reports.author_id
            FROM forensic_reports
            JOIN examinations
                ON forensic_reports.examination_id = examinations.id
            WHERE examinations.id = ?
        """, (examination_id,)).fetchone()

        if report is None:
            return None

        if user["id"] != report[3]:
            raise PermissionError(
                "You are not authorised to access this report."
            )

        return report

    finally:
        connection.close()


def get_draft_forensic_reports(authenticated_user):
    """Retrieve all DRAFT reports belonging to the active examiner."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        user = get_active_user(connection, authenticated_user)

        if user["role"] not in ("ADMIN", "FORENSIC EXAMINER"):
            raise PermissionError(
                "Only forensic examiners can submit forensic reports."
            )

        if not has_permission(user, "submit_forensic_reports"):
            raise PermissionError(
                "You do not have permission to submit forensic reports."
            )

        reports = connection.execute("""
            SELECT
                fr.id,
                fr.report_reference,
                fr.status,
                fr.current_version,
                e.examination_title,
                ev.evidence_number,
                c.case_number,
                c.title
            FROM forensic_reports fr

            JOIN examinations e
                ON fr.examination_id = e.id

            JOIN evidence ev
                ON e.evidence_id = ev.id

            JOIN cases c
                ON ev.case_id = c.id

            WHERE fr.author_id = ?
              AND fr.status = 'DRAFT'

            ORDER BY fr.created_at DESC
        """, (user["id"],)).fetchall()

        return reports

    finally:
        connection.close()
