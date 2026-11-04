from backend.auth import authenticate_user
from backend.access import access_evidence_file


user = authenticate_user(
    "john_investigator",
    "SecureTestPassword123!"
)

if user:
    try:
        file_path = access_evidence_file(
            "EVD-2026-001",
            user
        )

        print("Stored file:", file_path)
        print("File size:", file_path.stat().st_size, "bytes")

    except Exception as error:
        print("ERROR:", error)

else:
    print("Login failed.")