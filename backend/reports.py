import sqlite3
from pathlib import Path

from backend.auth import has_permission
from backend.audit import record_audit_event
from datetime import datetime, timezone
from backend.verify_chain import verify_chain

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)
from backend.time_utils import format_kenya_time
from backend.forensic_reports import get_court_examination_findings
from xml.sax.saxutils import escape




PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "database" / "evidence.db"

def get_authorized_user(connection, authenticated_user):
    """Verify that the requesting user is active."""

    if authenticated_user is None:
        raise PermissionError("Login required.")

    user = connection.execute("""
        SELECT id, username, full_name, role
        FROM users
        WHERE id = ? AND username = ? AND is_active = 1
    """, (
        authenticated_user.get("id"),
        authenticated_user.get("username")
    )).fetchone()

    if user is None:
        raise PermissionError("Active authenticated user not found.")

    return {
        "id": user[0],
        "username": user[1],
        "full_name": user[2],
        "role": user[3]
    }

def get_case_information(connection, case_number):
    """Retrieve information about a case."""

    return connection.execute("""
        SELECT *
        FROM cases
        WHERE case_number = ?
    """, (case_number,)).fetchone()


def get_case_evidence(connection, case_id):
    """Retrieve all evidence associated with a case."""

    return connection.execute("""
        SELECT
            evidence.id,
            evidence.evidence_number,
            evidence.original_filename,
            evidence.file_size,
            evidence.file_type,
            evidence.SHA_256,
            evidence.details,
            users.username,
            evidence.collected_at,
            evidence.status
        FROM evidence
        JOIN users
            ON evidence.collected_by = users.id
        WHERE evidence.case_id = ?
        ORDER BY evidence.id
    """, (case_id,)).fetchall()


def get_case_custody_history(connection, case_id):
    """Retrieve custody events for all evidence in a case."""

    return connection.execute("""
        SELECT
            evidence.evidence_number,
            custody_events.action,
            users.username,
            custody_events.event_time,
            custody_events.description,
            custody_events.evidence_hash,
            custody_events.previous_hash,
            custody_events.event_hash
        FROM custody_events
        JOIN evidence
            ON custody_events.evidence_id = evidence.id
        JOIN users
            ON custody_events.user_id = users.id
        WHERE evidence.case_id = ?
        ORDER BY custody_events.id
    """, (case_id,)).fetchall()

def get_authorized_cases(authenticated_user):
    """Retrieve cases the user is authorized to prepare court documents for."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        current_user = get_authorized_user(
            connection,
            authenticated_user
        )

        if not has_permission(
            current_user,
            "prepare_court_documents"
        ):
            raise PermissionError(
                "You do not have permission to prepare court documents."
            )

        if current_user["role"] == "ADMIN":

            return connection.execute("""
                SELECT id, case_number, title, status
                FROM cases
                ORDER BY created_at DESC
            """).fetchall()

        elif current_user["role"] == "PROSECUTOR":

            return connection.execute("""
                SELECT DISTINCT
                    cases.id,
                    cases.case_number,
                    cases.title,
                    cases.status
                FROM cases
                JOIN case_assignments
                    ON cases.id = case_assignments.case_id
                WHERE case_assignments.user_id = ?
                  AND case_assignments.assignment_role = 'PROSECUTOR'
                  AND case_assignments.status = 'ACTIVE'
                ORDER BY cases.created_at DESC
            """, (current_user["id"],)).fetchall()

        else:
            raise PermissionError(
                "Your role is not authorized to prepare court documents."
            )

    finally:
        connection.close()


def generate_report_data(case_number, authenticated_user):
    """Collect authorized case information and verify custody chains."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        current_user = get_authorized_user(
            connection,
            authenticated_user
        )

        if not has_permission(
            current_user,
            "generate_court_reports"
        ):
            raise PermissionError(
                "You do not have permission to generate court reports."
            )

        case = get_case_information(connection, case_number)

        if case is None:
            raise ValueError("Case not found.")

        case_id = case[0]

        # Prosecutors can only generate reports for assigned cases.
                # Prosecutors can only generate reports for assigned cases.
        if current_user["role"] == "PROSECUTOR":

            assignment = connection.execute("""
                SELECT id
                FROM case_assignments
                WHERE case_id = ?
                  AND user_id = ?
                  AND assignment_role = 'PROSECUTOR'
                  AND status = 'ACTIVE'
            """, (case_id, current_user["id"])).fetchone()

            if assignment is None:
                raise PermissionError(
                    "You are not actively assigned to this case."
                )

        evidence = get_case_evidence(connection, case_id)

        custody_history = get_case_custody_history(
            connection,
            case_id
        )

        integrity_records = get_case_integrity_records(
            connection,
            case_id
        )
        examinations = connection.execute("""
            SELECT
                examinations.id,
                examinations.examination_title,
                examinations.examination_scope,
                examinations.objective,
                examinations.methods,
                examinations.tools_used,
                examinations.procedure,
                examinations.started_at,
                examinations.completed_at,
                examinations.status,
                users.username,
                evidence.evidence_number
            FROM examinations
            JOIN evidence
                ON examinations.evidence_id = evidence.id
            JOIN users
                ON examinations.examiner_id = users.id
            WHERE evidence.case_id = ?
            ORDER BY examinations.created_at ASC
        """, (case_id,)).fetchall()

        examination_data = []

        for examination in examinations:
            findings = get_court_examination_findings(
                examination[0],
                authenticated_user
            )

            examination_data.append({
                "examination": examination,
                "findings": findings
            })
            for item in examination_data:
              examination_id = item["examination"][0]

              forensic_report = connection.execute("""
                SELECT
                    forensic_reports.id,
                    forensic_reports.report_reference,
                    forensic_reports.status,
                    forensic_reports.current_version
                FROM forensic_reports
                WHERE forensic_reports.examination_id = ?
              """, (examination_id,)).fetchone()

              item["forensic_report"] = None
              item["report_version"] = None

              if forensic_report:
                report_version = connection.execute("""
                    SELECT
                        version_number,
                        findings_summary,
                        limitations,
                        conclusion,
                        created_at,
                        submitted_at
                    FROM forensic_report_versions
                    WHERE report_id = ?
                      AND version_number = ?
                """, (
                    forensic_report[0],
                    forensic_report[3]
                )).fetchone()

                item["forensic_report"] = forensic_report
                item["report_version"] = report_version
            for item in examination_data:
              forensic_report = item["forensic_report"]

              item["review_history"] = []

              if forensic_report:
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
                    ORDER BY report_reviews.reviewed_at ASC
                """, (forensic_report[0],)).fetchall()

                item["review_history"] = reviews

    finally:
        connection.close()

    # Verify the custody chain of every evidence item.
    custody_chain_checks = []

    for item in evidence:
        evidence_number = item[1]

        events_checked = sum(
            1 for event in custody_history
            if event[0] == evidence_number
        )

        if events_checked == 0:
            status = "NO CUSTODY EVENTS"
            chain_valid = None
        else:
            chain_valid = verify_chain(evidence_number)

            status = (
                "VERIFIED" if chain_valid
                else "FAILED"
            )

        custody_chain_checks.append({
            "evidence_number": evidence_number,
            "events_checked": events_checked,
            "chain_valid": chain_valid,
            "status": status
        })

    report_data = {
        "case": case,
        "evidence": evidence,
        "custody_history": custody_history,
        "integrity_records": integrity_records,
        "custody_chain_checks": custody_chain_checks,
        "examination_data":  examination_data
    }

    record_audit_event(
        username=current_user["username"],
        action="COURT_REPORT_DATA_GENERATED",
        resource_type="CASE",
        resource_id=case_id,
        details=f"Collected report data for case {case_number}.",
        outcome="SUCCESS"
    )

    return report_data


def get_case_integrity_records(connection, case_id):
    """Retrieve integrity verification records for a case."""

    return connection.execute("""
        SELECT
            evidence.evidence_number,
            users.username,
            audit_logs.action,
            audit_logs.details,
            audit_logs.timestamp,
            audit_logs.outcome
        FROM audit_logs
        JOIN users
            ON audit_logs.user_id = users.id
        JOIN evidence
            ON audit_logs.reource_id = evidence.id
        WHERE evidence.case_id = ?
          AND audit_logs.resource_type = 'EVIDENCE'
          AND audit_logs.action = 'INTEGRITY_VERIFICATION'
        ORDER BY audit_logs.timestamp
    """, (case_id,)).fetchall()

def create_court_report_pdf(report_data, output_path, authenticated_user):
    """Generate a PDF report from collected DEMS report data."""

    def draw_page(canvas, document):
        """Draw report headers and footers on PDF pages."""

        canvas.saveState()

        page_width, page_height = A4

        # Header — omit from cover page
        if document.page > 1:
            canvas.setFont("Helvetica-Bold", 9)
            canvas.setFillColor(colors.HexColor("#263B5E"))

            canvas.drawString(
                20 * mm,
                page_height - 12 * mm,
                "DEMS | DIGITAL EVIDENCE REPORT"
            )

            canvas.setStrokeColor(colors.grey)
            canvas.line(
                20 * mm,
                page_height - 15 * mm,
                page_width - 20 * mm,
                page_height - 15 * mm
            )

        # Footer
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)

        canvas.drawString(
            20 * mm,
            12 * mm,
            f"Report: {report_reference}"
        )

        canvas.drawRightString(
            page_width - 20 * mm,
            12 * mm,
            f"Page {document.page}"
        )

        canvas.restoreState()

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=18,
        spaceAfter=8
    )

    section_style = styles["Heading2"]
    normal_style = styles["BodyText"]

    def wrapped_text(value, style=normal_style):
        """Safely format text so it wraps inside PDF table cells."""
        return Paragraph(
            escape(str(value or "Not provided")),
            style
        )

    story = []
    # Report generation details
    generated_at = datetime.now(timezone.utc).isoformat()

    report_reference = (
        f"DEMS-{report_data['case'][1]}-"
        f"{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    )

    generated_by = authenticated_user["full_name"]

    # Cover page
    story.append(Spacer(1, 45 * mm))

    story.append(Paragraph(
        "DIGITAL EVIDENCE MANAGEMENT SYSTEM",
        ParagraphStyle(
            "CoverHeading",
            parent=styles["Title"],
            alignment=TA_CENTER,
            fontSize=20,
            leading=26
        )
    ))

    story.append(Spacer(1, 15 * mm))

    story.append(Paragraph(
        "DIGITAL EVIDENCE REPORT",
        ParagraphStyle(
            "CoverSubtitle",
            parent=styles["Heading1"],
            alignment=TA_CENTER,
            fontSize=16
        )
    ))

    story.append(Spacer(1, 25 * mm))

    cover_data = [
        ["Report Reference", report_reference],
        ["Case Number", str(report_data["case"][1])],
        ["Case Title", str(report_data["case"][2])],
        ["Generated By", generated_by],
        ["Generating Role", authenticated_user["role"]],
        ["Generated At", format_kenya_time(generated_at)]
    ]

    cover_table = Table(
        cover_data,
        colWidths=[45 * mm, 110 * mm]
    )

    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#263B5E")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 9)
    ]))

    story.append(cover_table)

    story.append(Spacer(1, 30 * mm))

    story.append(Paragraph(
        "CONFIDENTIAL — DIGITAL INVESTIGATION RECORD",
        ParagraphStyle(
            "ConfidentialNotice",
            parent=normal_style,
            alignment=TA_CENTER,
            fontSize=9,
            textColor=colors.HexColor("#8B0000")
        )
    ))

    story.append(PageBreak())

    # Report heading
    story.append(Paragraph(
        "DIGITAL EVIDENCE REPORT",
        title_style
    ))

    story.append(Paragraph(
        "Digital Evidence Management System (DEMS)",
        styles["Normal"]
    ))

    story.append(Spacer(1, 15))

    # Case information
    case = report_data["case"]

    story.append(Paragraph(
        "1. CASE INFORMATION",
        section_style
    ))

    case_data = [
        ["Field", "Information"],
        ["Case Number", wrapped_text(case[1])],
        ["Title", wrapped_text(case[2])],
        ["Details", wrapped_text(case[3])],
        ["Status", wrapped_text(case[4])],
        ["Created At", wrapped_text(case[6])],
        ["Last Updated", wrapped_text(case[7])]
    ]

    case_table = Table(
        case_data,
        colWidths=[45 * mm, 115 * mm]
    )

    case_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(case_table)
    story.append(Spacer(1, 15))

    # Evidence register
    story.append(Paragraph(
        "2. EVIDENCE REGISTER",
        section_style
    ))

    story.append(Spacer(1, 8))

    for evidence in report_data["evidence"]:

        evidence_id = evidence[0]
        evidence_number = evidence[1]
        original_filename = evidence[2]
        file_size = evidence[3]
        file_type = evidence[4]
        sha256 = evidence[5]
        details = evidence[6]
        collected_by = evidence[7]
        collected_at = evidence[8]
        status = evidence[9]

        evidence_data = [
            ["Field", "Information"],
            ["Evidence Number", wrapped_text(evidence_number)],
            ["Original Filename", wrapped_text(original_filename)],
            ["File Size", wrapped_text(f"{file_size} bytes")],
            ["File Type", wrapped_text(file_type)],
            ["SHA-256", Paragraph(
                escape(str(sha256)),
                ParagraphStyle(
                    f"Hash{evidence_id}",
                    parent=normal_style,
                    fontName="Courier",
                    fontSize=7,
                    leading=9,
                    wordWrap="CJK"
                )
            )],
            ["Details", wrapped_text(details)],
            ["Collected By", wrapped_text(collected_by)],
            ["Collected At", wrapped_text(collected_at)],
            ["Status", wrapped_text(status)]
        ]

        evidence_table = Table(
            evidence_data,
            colWidths=[40 * mm, 120 * mm],
            repeatRows=1
        )

        evidence_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(evidence_table)
        story.append(Spacer(1, 12))

    # Chain of custody
    story.append(Paragraph(
        "3. CHAIN OF CUSTODY HISTORY",
        section_style
    ))

    story.append(Spacer(1, 8))

    custody_events = report_data["custody_history"]

    if not custody_events:
        story.append(Paragraph(
            "No custody events have been recorded for this case.",
            normal_style
        ))

    else:
        for event in custody_events:

            evidence_number = event[0]
            action = event[1]
            username = event[2]
            event_time = event[3]
            description = event[4]
            evidence_hash = event[5]
            previous_hash = event[6]
            event_hash = event[7]

            event_data = [
                ["Field", "Information"],
                ["Evidence Number", str(evidence_number)],
                ["Action", str(action)],
                ["User", str(username)],
                ["Date and Time", str(event_time)],
                ["Description", str(description or "Not provided")],
                ["Evidence SHA-256", Paragraph(
                    str(evidence_hash),
                    ParagraphStyle(
                        "EvidenceHash",
                        parent=normal_style,
                        fontName="Courier",
                        fontSize=6,
                        leading=8,
                        wordWrap="CJK"
                    )
                )],
                ["Previous Event Hash", Paragraph(
                    str(previous_hash),
                    ParagraphStyle(
                        "PreviousHash",
                        parent=normal_style,
                        fontName="Courier",
                        fontSize=6,
                        leading=8,
                        wordWrap="CJK"
                    )
                )],
                ["Current Event Hash", Paragraph(
                    str(event_hash),
                    ParagraphStyle(
                        "CurrentHash",
                        parent=normal_style,
                        fontName="Courier",
                        fontSize=6,
                        leading=8,
                        wordWrap="CJK"
                    )
                )]
            ]

            custody_table = Table(
                event_data,
                colWidths=[40 * mm, 120 * mm]
            )

            custody_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0),
                 colors.HexColor("#263B5E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6)
            ]))

            story.append(custody_table)
            story.append(Spacer(1, 12))

    # Custody chain verification results
    story.append(Paragraph(
        "4. CUSTODY CHAIN VERIFICATION RESULTS",
        section_style
    ))

    story.append(Spacer(1, 8))

    chain_checks = report_data["custody_chain_checks"]

    if not chain_checks:
        story.append(Paragraph(
            "No evidence items were available for custody-chain verification.",
            normal_style
        ))

    else:
        chain_data = [[
            "Evidence Number",
            "Events Checked",
            "Verification Result"
        ]]

        for check in chain_checks:
            chain_data.append([
                str(check["evidence_number"]),
                str(check["events_checked"]),
                str(check["status"])
            ])

        chain_table = Table(
            chain_data,
            colWidths=[55 * mm, 40 * mm, 65 * mm],
            repeatRows=1
        )

        chain_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#263B5E")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 7)
        ]))

        story.append(chain_table)

    story.append(Spacer(1, 12))

    # Integrity verification records
    story.append(Paragraph(
        "5. INTEGRITY VERIFICATION RESULTS",
        section_style
    ))

    story.append(Spacer(1, 8))

    integrity_records = report_data["integrity_records"]

    if not integrity_records:
        story.append(Paragraph(
            "No integrity verification attempts have been recorded.",
            normal_style
        ))

    else:
        integrity_data = [[
            "Evidence Number",
            "Performed by",
            "Date and Time",
            "Outcome",
            "Details"
        ]]

        for record in integrity_records:

            evidence_number = record[0]
            username = record[1]
            action = record[2]
            details = record[3]
            timestamp = record[4]
            outcome = record[5]

            integrity_data.append([
                str(evidence_number),
                str(username),
                Paragraph(format_kenya_time(timestamp), normal_style),
                str(outcome),
                Paragraph(
                    str(details or "No details recorded"),
                    normal_style
                )
            ])

        integrity_table = Table(
            integrity_data,
            colWidths=[
                27 * mm,
                25 * mm,
                35 * mm,
                20 * mm,
                53 * mm
            ],
            repeatRows=1
        )

        integrity_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#263B5E")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5)
        ]))

        story.append(integrity_table)

    story.append(Spacer(1, 12))

    # Forensic examinations and reports
    story.append(Paragraph(
        "6. FORENSIC EXAMINATIONS AND REPORTS",
        section_style
    ))

    story.append(Spacer(1, 8))

    examination_data = report_data.get("examination_data", [])

    if not examination_data:
        story.append(Paragraph(
            "No forensic examinations have been recorded for this case.",
            normal_style
        ))

    else:
        for item in examination_data:

            examination = item["examination"]
            findings = item["findings"]
            forensic_report = item["forensic_report"]
            report_version = item["report_version"]
            review_history = item["review_history"]

            story.append(Spacer(1, 10))

            story.append(Paragraph(
                f"Examination: {escape(str(examination[1]))}",
                styles["Heading3"]
            ))

            examination_details = [
                ["Field", "Information"],
                ["Evidence Number", wrapped_text(examination[11])],
                ["Examiner", wrapped_text(examination[10])],
                ["Scope", wrapped_text(examination[2])],
                ["Objective", wrapped_text(examination[3])],
                ["Methods Used", wrapped_text(examination[4])],
                ["Tools Used", wrapped_text(examination[5])],
                ["Procedure", wrapped_text(examination[6])],
                ["Started At", wrapped_text(examination[7])],
                ["Completed At", wrapped_text(examination[8] or "Not completed")],
                ["Examination Status", wrapped_text(examination[9])]
            ]

            examination_table = Table(
                examination_details,
                colWidths=[40 * mm, 120 * mm]
            )

            examination_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6)
            ]))

            story.append(examination_table)
            story.append(Spacer(1, 8))

            # Examination findings
            story.append(Paragraph(
                "Examination Findings",
                styles["Heading4"]
            ))

            if not findings:
                story.append(Paragraph(
                    "No findings have been recorded.",
                    normal_style
                ))

            else:
                for finding in findings:

                    story.append(Paragraph(
                        f"<b>{escape(str(finding[1]))}</b>",
                        normal_style
                    ))

                    story.append(
                        wrapped_text(finding[2])
                    )

                    story.append(Paragraph(
                        f"Recorded: {escape(str(finding[3]))}",
                        styles["Italic"]
                    ))

                    story.append(Spacer(1, 6))

            story.append(Spacer(1, 8))

            # Forensic report
            story.append(Paragraph(
                "Forensic Report",
                styles["Heading4"]
            ))

            if not forensic_report:
                story.append(Paragraph(
                    "No forensic report has been generated for this examination.",
                    normal_style
                ))

            else:
                report_status = forensic_report[2]
                forensic_report_reference = forensic_report[1]
                current_version = forensic_report[3]

                report_details = [
                    ["Field", "Information"],
                    ["Report Reference", wrapped_text(forensic_report_reference)],
                    ["Report Status", wrapped_text(report_status)],
                    ["Current Version", wrapped_text(current_version)]
                ]

                report_table = Table(
                    report_details,
                    colWidths=[40 * mm, 120 * mm]
                )

                report_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 6)
                ]))

                story.append(report_table)

                if report_version:
                    version_details = [
                        ["Field", "Information"],
                        ["Version", wrapped_text(report_version[0])],
                        ["Findings Summary", wrapped_text(report_version[1])],
                        ["Limitations", wrapped_text(report_version[2])],
                        ["Conclusion", wrapped_text(report_version[3])],
                        ["Created At", wrapped_text(
                            format_kenya_time(report_version[4])
                            if report_version[4] else "Not recorded"
                        )],
                        ["Submitted At", wrapped_text(
                            format_kenya_time(report_version[5])
                            if report_version[5] else "Not submitted"
                        )]
                    ]

                    version_table = Table(
                        version_details,
                        colWidths=[40 * mm, 120 * mm]
                    )

                    version_table.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 6)
                    ]))

                    story.append(version_table)

                    story.append(Spacer(1, 8))

                    story.append(Paragraph(
                        "Prosecutor Review History",
                        styles["Heading4"]
                    ))

                    review_cell_style = ParagraphStyle(
                        "ReviewCell",
                        parent=normal_style,
                        fontSize=8,
                        leading=10
                    )

                    review_header_style = ParagraphStyle(
                        "ReviewHeader",
                        parent=review_cell_style,
                        fontName="Helvetica-Bold",
                        textColor=colors.white
                    )

                    review_data = [[
                        Paragraph("Version", review_header_style),
                        Paragraph("Prosecutor", review_header_style),
                        Paragraph("Decision", review_header_style),
                        Paragraph("Comments", review_header_style),
                        Paragraph("Reviewed At", review_header_style)
                    ]]

                    for review in review_history:
                        review_data.append([
                            wrapped_text(review[0], review_cell_style),
                            wrapped_text(review[1], review_cell_style),
                            wrapped_text(str(review[2]).replace("_", " "), review_cell_style),
                            wrapped_text(review[3] or "No comments", review_cell_style),
                            wrapped_text(format_kenya_time(review[4]), review_cell_style)
                        ])

                    review_table = Table(
                        review_data,
                        colWidths=[18 * mm, 30 * mm, 32 * mm, 48 * mm, 32 * mm],
                        repeatRows=1
                    )

                    review_table.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263B5E")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5)
                    ]))

                    story.append(review_table)

    # Legal disclaimer
    story.append(Spacer(1, 12))

    story.append(Paragraph(
        "This report documents information retrieved from the DEMS database. "
        "It does not independently establish legal admissibility.",
        normal_style
    ))

    # Build the final PDF
    document.build(story, onFirstPage=draw_page, onLaterPages=draw_page)

    return output_path