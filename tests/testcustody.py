

from backend.auth import authenticate_user
from backend.custody import record_custody_event, show_custody_history

user = authenticate_user(
    "john_investigator",
    "SecureTestPassword123!"
)

if user:
    record_custody_event(
        "EVD-2026-002",
        user,
        "ACCESSED",
        "Testing custody logging."
    )

    show_custody_history("EVD-2026-002", user)
else:
    print("Login failed.")