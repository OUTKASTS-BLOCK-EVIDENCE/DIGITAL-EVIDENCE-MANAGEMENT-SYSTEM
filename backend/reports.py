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

        evidence = get_case_evidence(connection, case_id)

        custody_history = get_case_custody_history(
            connection,
            case_id
        )

        integrity_records = get_case_integrity_records(
            connection,
            case_id
        )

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
        "custody_chain_checks": custody_chain_checks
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
      bottomMargin=20 * mm,
      onPage=draw_page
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
        ["Case Number", str(case[1])],
        ["Title", str(case[2])],
        ["Details", str(case[3] or "Not provided")],
        ["Status", str(case[4])],
        ["Created At", str(case[6])],
        ["Last Updated", str(case[7])]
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
        ["Evidence Number", str(evidence_number)],
        ["Original Filename", str(original_filename)],
        ["File Size", f"{file_size} bytes"],
        ["File Type", str(file_type)],
        ["SHA-256", Paragraph(
            str(sha256),
            ParagraphStyle(
                f"Hash{evidence_id}",
                parent=normal_style,
                fontName="Courier",
                fontSize=7,
                leading=9,
                wordWrap="CJK"
            )
        )],
        ["Details", str(details or "Not provided")],
        ["Collected By", str(collected_by)],
        ["Collected At", str(collected_at)],
        ["Status", str(status)]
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
