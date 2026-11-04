
from backend.audit import (
    record_audit_event,
    show_audit_logs
)


if __name__ == "__main__":

    record_audit_event(
        username="test_investigator",
        action="EVIDENCE_REGISTERED",
        resource_type="EVIDENCE",
        resource_id=1,
        details="Testing the audit logging functionality.",
        outcome="SUCCESS"
    )

    show_audit_logs()
