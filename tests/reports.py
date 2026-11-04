from backend.auth import authenticate_user
from backend.reports import generate_report_data


prosecutor = authenticate_user(
    "john_reviewer",
    "ReviewerTestPassword123!"
)

if prosecutor:
    try:
        report = generate_report_data(
            "CASE-2026-001",
            prosecutor
        )

        print("\n--- CASE INFORMATION ---")
        print(report["case"])

        print("\n--- EVIDENCE RECORDS ---")

        for item in report["evidence"]:
            print(item)

        print("\n--- CHAIN OF CUSTODY ---")

        for event in report["custody_history"]:
            print(event)

        print("\n--- INTEGRITY VERIFICATION RECORDS ---")

        for record in report["integrity_records"]:
            print(record)

    except Exception as error:
        print("ERROR:", error)

else:
    print("Prosecutor login failed.")