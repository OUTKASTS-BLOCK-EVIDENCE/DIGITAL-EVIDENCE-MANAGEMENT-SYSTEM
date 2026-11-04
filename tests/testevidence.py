
from backend.auth import authenticate_user
from backend.evidence import register_evidence

# # Log in as an investigator.
# user = authenticate_user(
#     "john_investigator",
#     "SecureTestPassword123!"
# )

# # Register evidence if login succeeds.
# if user:
#     register_evidence(
#         evidence_number="EVD-2026-004",
#         case_number="CASE-2026-001",
#         authenticated_user=user,
#         source_file="storage/sample_evidence.txt",
#         details="Testing permission-controlled evidence registration."
#     )
# else:
#     print("Login failed.")

from backend.auth import authenticate_user
from backend.evidence import register_evidence

# Authenticate the reviewer.
reviewer = authenticate_user(
    "john_reviewer",
    "ReviewerTestPassword123!"
)

if reviewer:
    try:
        register_evidence(
            evidence_number="EVD-2026-005",
            case_number="CASE-2026-001",
            authenticated_user=reviewer,
            source_file="storage/sample_evidence.txt",
            details="Testing reviewer access restrictions."
        )

    except PermissionError as error:
        print("ACCESS DENIED:", error)

else:
    print("Reviewer login failed.")

