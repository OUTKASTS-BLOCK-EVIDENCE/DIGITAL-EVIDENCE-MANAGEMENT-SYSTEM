from backend.auth import authenticate_user
from backend.access import download_evidence


user = authenticate_user(
    "john_reviewer",
    "ReviewerTestPassword123!"
)

if user:
    try:
        filename, file_data, file_type = download_evidence(
            "EVD-2026-001",
            user
        )

        print("Download prepared successfully!")
        print("Filename:", filename)
        print("File type:", file_type)
        print("File size:", len(file_data), "bytes")

    except Exception as error:
        print("ERROR:", error)

else:
    print("Login failed.")