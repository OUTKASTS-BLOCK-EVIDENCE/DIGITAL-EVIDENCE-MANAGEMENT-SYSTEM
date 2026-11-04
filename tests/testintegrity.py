from backend.auth import authenticate_user
from backend.integrity import verify_evidence


# Test 1: Authorized forensic examiner
examiner = authenticate_user(
    "jane_examiner",
    "ExaminerTestPassword123!"
)
if examiner:
    print("\n--- FORENSIC EXAMINER TEST ---")

    result = verify_evidence(
        "EVD-2026-001",
        examiner
    )

    print("Verification result:", result)

else:
    print("Forensic examiner login failed.")


# Test 2: Unauthorized investigator
investigator = authenticate_user(
    "john_investigator",
    "SecureTestPassword123!"
)

if investigator:
    print("\n--- INVESTIGATOR ACCESS TEST ---")

    try:
        verify_evidence(
            "EVD-2026-001",
            investigator
        )

    except PermissionError as error:
        print("ACCESS DENIED:", error)

else:
    print("Investigator login failed.")