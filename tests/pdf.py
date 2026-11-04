from pathlib import Path

from backend.auth import authenticate_user
from backend.reports import (
    generate_report_data,
    create_court_report_pdf
)


prosecutor = authenticate_user(
    "john_reviewer",
    "ReviewerTestPassword123!"
)

if prosecutor:

    report_data = generate_report_data(
        "CASE-2026-001",
        prosecutor
    )

    # Diagnostic information
    print("\n--- REPORT DATA DIAGNOSTIC ---")

    print("Evidence records:", len(report_data["evidence"]))
    print("Custody events:", len(report_data["custody_history"]))
    print("Chain checks:", len(report_data["custody_chain_checks"]))
    print("Integrity records:", len(report_data["integrity_records"]))

    print("\nCustody history:")
    for event in report_data["custody_history"]:
        print(event[0], event[1])

    print("\nChain checks:")
    for check in report_data["custody_chain_checks"]:
        print(check)

    print("--- END DIAGNOSTIC ---\n")

    # Generate PDF
    output_path = Path("reports/CASE-2026-001.pdf")

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    create_court_report_pdf(
        report_data,
        output_path,
        prosecutor
    )

    print("PDF REPORT GENERATED SUCCESSFULLY!")
    print("Location:", output_path.resolve())

else:
    print("Prosecutor login failed.")