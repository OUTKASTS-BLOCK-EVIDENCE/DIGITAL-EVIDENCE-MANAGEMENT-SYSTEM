from backend.auth import authenticate_user
from backend.access import get_evidence_metadata


user = authenticate_user(
    "john_investigator",
    "SecureTestPassword123!"
)

if user:
    metadata = get_evidence_metadata(
        "EVD-2026-001",
        user
    )

    print("\n--- EVIDENCE METADATA ---")

    for key, value in metadata.items():
        print(f"{key}: {value}")

else:
    print("Login failed.")