import sqlite3
import tempfile
import shutil
import filecmp
from pathlib import Path

import streamlit as st
from backend.cases import (
    create_case,
    get_all_cases,
    update_case_status,
    get_case_activity,
    assign_user_to_case,
    get_case_assignments,
)
from backend.auth import (
    authenticate_user,
    has_permission,
    register_user,
    AuthenticationError,
    get_users,
    approve_user,
    reject_user,
    change_user_role,
    set_user_active,
)
from backend.dashboard import get_dashboard_statistics
from backend.evidence import register_evidence
from backend.access import get_evidence_metadata, download_evidence
from backend.integrity import verify_evidence
from backend.custody import record_custody_event, show_custody_history
from backend.time_utils import format_kenya_time
from backend.dashboard import get_recent_activity
from backend.reports import (
    generate_report_data,
    get_case_integrity_records,
    get_authorized_cases,
    get_case_information,
    get_case_evidence,
    create_court_report_pdf,
    DATABASE_PATH,
)

from backend.forensic_reports import (
    create_examination,
    add_examination_finding,
    get_examination_findings,
    create_forensic_report,
    complete_examination,
    submit_forensic_report,
    get_submitted_reports,
    review_forensic_report,
    revise_forensic_report,
    get_examinations,
    get_reportable_examinations,
    get_assigned_forensic_cases,
    get_evidence_for_case,
    get_forensic_report,
    get_report_for_examination,
    get_draft_forensic_reports,
    get_report_review_comments,
    get_reviewed_reports,
    get_report_review_history,
    get_court_examination_findings,
)

from backend.section_106b import (
    create_section_106b_certificate,
    get_case_certificates,
    create_section_106b_certificate_pdf,
    verify_section_106b_certificate,
)
from backend.audit import record_audit_event


# Page configuration
st.set_page_config(
    page_title="DEMS | Digital Evidence Management", page_icon="", layout="wide"
)

# Session initialization
if "authenticated_user" not in st.session_state:
    st.session_state.authenticated_user = None


def login():
    st.title("DEMS")
    st.subheader("Digital Evidence Management System")

    st.write(
        "Secure digital evidence management "
        "for investigations and court proceedings."
    )

    roles = ["ADMIN", "INVESTIGATOR", "FORENSIC EXAMINER", "PROSECUTOR"]

    login_tab, signup_tab = st.tabs(["Sign In", "Sign Up"])

    # ------------------------------------------
    # SIGN IN
    # ------------------------------------------

    with login_tab:

        st.subheader("Sign in to your account")

        with st.form("login_form"):

            username = st.text_input("Username")

            password = st.text_input("Password", type="password")

            selected_role = st.selectbox("Select your assigned role", roles)

            submitted = st.form_submit_button("Sign In", use_container_width=True)

        if submitted:

            if not username.strip() or not password:
                st.warning("Please enter your username and password.")

            else:
                try:
                    user = authenticate_user(username.strip(), password, selected_role)

                    if user:
                        st.session_state.authenticated_user = user
                        st.rerun()

                    else:
                        st.error("Invalid username or password.")

                except AuthenticationError as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Login failed: {error}")

    # ------------------------------------------
    # SIGN UP
    # ------------------------------------------

    with signup_tab:

        st.subheader("Create a DEMS account")

        st.info(
            "New accounts require administrator approval " "before you can sign in."
        )

        left, center, right = st.columns([1, 1.5, 1])

        with center:
           with st.form("signup_form"):

            full_name = st.text_input("Full Name")

            new_username = st.text_input("Choose a Username")

            new_password = st.text_input("Create Password", type="password")

            confirm_password = st.text_input("Confirm Password", type="password")

            requested_role = st.selectbox("Select Requested Role", roles)

            signup_submitted = st.form_submit_button(
                "Create Account", use_container_width=True
            )

        if signup_submitted:

            if not full_name.strip() or not new_username.strip():
                st.warning("Please provide your full name and username.")

            elif new_password != confirm_password:
                st.error("Your passwords do not match.")

            elif len(new_password) < 12:
                st.error("Your password must contain at least 12 characters.")

            else:
                try:
                    registered = register_user(
                        new_username.strip(),
                        new_password,
                        full_name.strip(),
                        requested_role,
                    )

                    if registered:
                        st.success(
                            "Registration successful! "
                            "Your account is awaiting administrator approval."
                        )
                    else:
                        st.error(
                            "Registration failed. "
                            "That username may already be taken."
                        )

                except ValueError as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Registration failed: {error}")


def user_management(user):
    st.title("User Management")
    st.write("Review registrations and manage DEMS user accounts.")

    roles = ["ADMIN", "INVESTIGATOR", "FORENSIC EXAMINER", "PROSECUTOR"]

    try:
        all_users = get_users(user)
    except Exception as error:
        st.error(f"Could not retrieve user accounts: {error}")
        return

    # Account overview
    pending_users = [
        account for account in all_users if account["account_status"] == "PENDING"
    ]

    approved_users = [
        account for account in all_users if account["account_status"] == "APPROVED"
    ]

    deactivated_users = [
        account for account in all_users if account["account_status"] == "DEACTIVATED"
    ]

    rejected_users = [
        account for account in all_users if account["account_status"] == "REJECTED"
    ]

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Pending", len(pending_users))
    col2.metric("Approved", len(approved_users))
    col3.metric("Deactivated", len(deactivated_users))
    col4.metric("Rejected", len(rejected_users))

    st.divider()

    # Pending registrations
    st.subheader("Pending Registration Requests")

    pending_search = st.text_input(
        "Search pending users",
        placeholder="Search by name or username...",
        key="pending_user_search",
    )

    pending_role_filter = st.selectbox(
        "Filter by requested role", ["ALL"] + roles, key="pending_role_filter"
    )

    filtered_pending_users = [
        account
        for account in pending_users
        if (
            pending_search.lower() in account["full_name"].lower()
            or pending_search.lower() in account["username"].lower()
        )
        and (
            pending_role_filter == "ALL"
            or account["requested_role"] == pending_role_filter
        )
    ]

    if not filtered_pending_users:
        st.info("There are no pending registration requests.")
    else:
        for account in filtered_pending_users:
            with st.expander(f"{account['full_name']} — {account['username']}"):
                st.write(f"**User ID:** {account['id']}")
                st.write(f"**Requested role:** {account['requested_role']}")
                st.write(
                    f"**Registration date:** "
                    f"{format_kenya_time(account['created_at'])}"
                )

                with st.form(f"approve_form_{account['id']}"):
                    assigned_role = st.selectbox(
                        "Assign role",
                        roles,
                        index=(
                            roles.index(account["requested_role"])
                            if account["requested_role"] in roles
                            else roles.index("INVESTIGATOR")
                        ),
                        key=f"assigned_role_{account['id']}",
                    )

                    approve_clicked = st.form_submit_button(
                        "Approve Account", use_container_width=True
                    )

                if approve_clicked:
                    try:
                        approve_user(user, account["id"], assigned_role)
                        st.success(f"{account['username']} has been approved.")
                        st.rerun()
                    except Exception as error:
                        st.error(f"Approval failed: {error}")

                with st.form(f"reject_form_{account['id']}"):
                    reject_clicked = st.form_submit_button(
                        "Reject Registration", use_container_width=True
                    )

                if reject_clicked:
                    try:
                        reject_user(user, account["id"])
                        st.success(
                            f"{account['username']}'s registration was rejected."
                        )
                        st.rerun()
                    except Exception as error:
                        st.error(f"Rejection failed: {error}")

    st.divider()

    # Existing accounts
    st.subheader("Manage Existing Accounts")

    existing_search = st.text_input(
        "Search existing users",
        placeholder="Search by name or username...",
        key="existing_user_search",
    )

    filter_col1, filter_col2 = st.columns(2)

    with filter_col1:
        existing_role_filter = st.selectbox(
            "Filter by role", ["ALL"] + roles, key="existing_role_filter"
        )

    with filter_col2:
        existing_status_filter = st.selectbox(
            "Filter by account status",
            ["ALL", "APPROVED", "DEACTIVATED"],
            key="existing_status_filter",
        )

    existing_accounts = approved_users + deactivated_users

    filtered_existing_accounts = [
        account
        for account in existing_accounts
        if (
            existing_search.lower() in account["full_name"].lower()
            or existing_search.lower() in account["username"].lower()
        )
        and (existing_role_filter == "ALL" or account["role"] == existing_role_filter)
        and (
            existing_status_filter == "ALL"
            or account["account_status"] == existing_status_filter
        )
    ]

    if not filtered_existing_accounts:
        st.info("There are no existing approved accounts.")
    else:
        for account in filtered_existing_accounts:
            with st.expander(
                f"{account['full_name']} — {account['username']} "
                f"({account['account_status']})"
            ):
                st.write(f"**User ID:** {account['id']}")
                st.write(f"**Current role:** {account['role']}")
                st.write(f"**Requested role:** {account['requested_role']}")

                is_self = account["id"] == user["id"]

                if account["account_status"] == "APPROVED":
                    if is_self:
                        st.info("You cannot modify your own account here.")
                    else:
                        with st.form(f"role_form_{account['id']}"):
                            new_role = st.selectbox(
                                "Change assigned role",
                                roles,
                                index=roles.index(account["role"]),
                                key=f"new_role_{account['id']}",
                            )

                            role_clicked = st.form_submit_button("Update Role")

                        if role_clicked:
                            try:
                                change_user_role(user, account["id"], new_role)
                                st.success("User role updated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Role update failed: {error}")

                        with st.form(f"deactivate_form_{account['id']}"):
                            deactivate_clicked = st.form_submit_button(
                                "Deactivate Account", use_container_width=True
                            )

                        if deactivate_clicked:
                            try:
                                set_user_active(user, account["id"], False)
                                st.success("Account deactivated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Deactivation failed: {error}")

                elif account["account_status"] == "DEACTIVATED":
                    if is_self:
                        st.info("You cannot reactivate your own account here.")
                    else:
                        if st.button(
                            "Reactivate Account", key=f"reactivate_{account['id']}"
                        ):
                            try:
                                set_user_active(user, account["id"], True)
                                st.success("Account reactivated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Reactivation failed: {error}")

    st.divider()

    # Rejected registrations are retained for record keeping
    st.subheader("Rejected Registrations")
    rejected_search = st.text_input(
        "Search rejected registrations",
        placeholder="Search by name or username...",
        key="rejected_user_search",
    )

    filtered_rejected_users = [
        account
        for account in rejected_users
        if (
            rejected_search.lower() in account["full_name"].lower()
            or rejected_search.lower() in account["username"].lower()
        )
    ]

    if filtered_rejected_users:
        st.dataframe(
            [
                {
                    "User ID": account["id"],
                    "Username": account["username"],
                    "Full Name": account["full_name"],
                    "Requested Role": account["requested_role"],
                    "Status": account["account_status"],
                }
                for account in filtered_rejected_users
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("There are no rejected registrations.")


def case_management(user):
    st.title(":material/folder: Case Management")

    # Create a new case
    st.subheader("Create New Case")

    with st.form("create_case_form"):
        case_number = st.text_input("Case Number", placeholder="CASE-2026-001")

        title = st.text_input("Case Title")
        details = st.text_area("Case Description")

        submitted = st.form_submit_button("Create Case")

    if submitted:
        try:
            case_id = create_case(case_number, title, details, user)

            st.success(
                f"Case {case_number} created successfully! " f"Database ID: {case_id}"
            )
            st.rerun()

        except sqlite3.IntegrityError:
            st.error("That case number already exists.")

        except (ValueError, PermissionError) as error:
            st.error(str(error))

        except Exception as error:
            st.error(f"An unexpected error occurred: {error}")

    st.divider()

    # Existing cases and filters
    st.subheader("Existing Cases")

    try:
        cases = get_all_cases(user)

        if cases:

            statuses = [
                "OPEN",
                "UNDER INVESTIGATION",
                "PENDING REVIEW",
                "CLOSED",
                "ARCHIVED",
            ]

            # Search and filter controls
            col1, col2 = st.columns(2)

            with col1:
                search_query = st.text_input(
                    ":material/search: Search Cases",
                    placeholder="Search case number or title...",
                )

            with col2:
                selected_status = st.selectbox(
                    "Filter by Status", ["ALL STATUSES"] + statuses
                )

            # Apply search and status filters
            filtered_cases = []

            for case in cases:
                matches_search = (
                    search_query.strip().lower() in f"{case[1]} {case[2]}".lower()
                )

                matches_status = (
                    selected_status == "ALL STATUSES" or case[4] == selected_status
                )

                if matches_search and matches_status:
                    filtered_cases.append(case)

            st.caption(f"Showing {len(filtered_cases)} of {len(cases)} cases")

            if filtered_cases:

                case_data = [
                    {
                        "Case Number": case[1],
                        "Title": case[2],
                        "Description": case[3],
                        "Status": case[4],
                        "Created By": case[5],
                        "Created At": case[6],
                    }
                    for case in filtered_cases
                ]

                st.dataframe(case_data, use_container_width=True, hide_index=True)

                # Update case status
                st.subheader("Update Case Status")

                case_options = {
                    f"{case[1]} — {case[2]}": case for case in filtered_cases
                }

                with st.form("update_case_status_form"):

                    selected_case_label = st.selectbox(
                        "Select Case", list(case_options.keys())
                    )

                    selected_case = case_options[selected_case_label]
                    current_status = selected_case[4]

                    available_statuses = statuses.copy()

                    # Preserve any existing status not in the list
                    if current_status not in available_statuses:
                        available_statuses.append(current_status)

                    new_status = st.selectbox(
                        "New Status",
                        available_statuses,
                        index=available_statuses.index(current_status),
                    )

                    update_submitted = st.form_submit_button("Update Status")

                if update_submitted:
                    try:
                        update_case_status(selected_case[1], new_status, user)

                        st.success(f"Status updated for {selected_case[1]}.")
                        st.rerun()

                    except (ValueError, PermissionError) as error:
                        st.error(str(error))

                    except Exception as error:
                        st.error(f"Could not update status: {error}")

            else:
                st.info("No cases match your search or selected status.")

        else:
            st.info("No cases have been registered yet.")

    except Exception as error:
        st.error(f"Could not retrieve cases: {error}")


def evidence_registration(user):
    st.title(":material/upload_file: Evidence Registration")

    if not has_permission(user, "register_evidence"):
        st.error("You do not have permission to register evidence.")
        return

    try:
        cases = get_all_cases(user)

        if not cases:
            st.info("Create a case before registering evidence.")
            return

        # Search for an associated case
        st.subheader("Select Associated Case")

        search_query = st.text_input(
            "🔍 Search Cases", placeholder="Enter case number or title..."
        )

        matching_cases = [
            case
            for case in cases
            if search_query.strip().lower() in f"{case[1]} {case[2]}".lower()
        ]

        if not matching_cases:
            st.warning("No matching cases found.")
            return

        case_options = {f"{case[1]} — {case[2]}": case[1] for case in matching_cases}

        st.caption(f"Found {len(matching_cases)} matching case(s).")

        # Supported evidence file categories
        file_types = {
            "Documents": ["pdf", "doc", "docx", "txt", "rtf"],
            "Images": ["jpg", "jpeg", "png", "gif", "tiff", "bmp"],
            "Audio": ["mp3", "wav", "m4a", "aac", "flac"],
            "Video": ["mp4", "avi", "mov", "mkv", "wmv"],
            "Archives": ["zip", "rar", "7z", "tar", "gz"],
            "Forensic Files": ["e01", "dd", "img", "pcap", "pcapng", "evtx", "log"],
        }

        with st.form("register_evidence_form"):

            evidence_number = st.text_input(
                "Evidence Number", placeholder="EVD-2026-005"
            )

            selected_case_label = st.selectbox(
                "Select Associated Case", list(case_options.keys())
            )

            selected_file_type = st.selectbox(
                "Select Evidence File Type",
                [
                    "Documents",
                    "Images",
                    "Audio",
                    "Video",
                    "Archives",
                    "Forensic Files",
                    "All Supported",
                ],
            )

            if selected_file_type == "All Supported":
                allowed_extensions = [
                    extension
                    for extensions in file_types.values()
                    for extension in extensions
                ]
            else:
                allowed_extensions = file_types[selected_file_type]

            uploaded_file = st.file_uploader(
                "Upload Evidence File", type=allowed_extensions
            )

            evidence_details = st.text_area("Evidence Description")

            registration_submitted = st.form_submit_button("Register Evidence")

        if registration_submitted:

            if not evidence_number.strip():
                st.warning("Please enter an evidence number.")

            elif uploaded_file is None:
                st.warning("Please upload an evidence file.")

            else:
                case_number = case_options[selected_case_label]

                try:
                    with tempfile.TemporaryDirectory() as temp_dir:

                        temp_file_path = Path(temp_dir) / Path(uploaded_file.name).name

                        temp_file_path.write_bytes(uploaded_file.getbuffer())

                        evidence_id = register_evidence(
                            evidence_number.strip(),
                            case_number,
                            user,
                            temp_file_path,
                            evidence_details.strip(),
                        )

                    st.success(
                        f"Evidence registered successfully! "
                        f"Database ID: {evidence_id}"
                    )

                except (
                    ValueError,
                    PermissionError,
                    FileNotFoundError,
                    FileExistsError,
                    sqlite3.IntegrityError,
                ) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Evidence registration failed: {error}")

    except Exception as error:
        st.error(f"Could not load cases: {error}")


def evidence_access(user):
    st.title(":material/search: Evidence Access")

    if not has_permission(user, "access_evidence"):
        st.error("You do not have permission to access evidence.")
        return

    evidence_number = st.text_input(
        "Enter Evidence Number",
        key="access_evidence_number",
        placeholder="EVD-2026-001",
    )

    if st.button("Search Evidence"):
        # Clear previous search and download results.
        st.session_state.pop("evidence_metadata", None)
        st.session_state.pop("download_data", None)

        if not evidence_number.strip():
            st.warning("Please enter an evidence number.")

        else:
            try:
                metadata = get_evidence_metadata(evidence_number.strip(), user)

                st.session_state.evidence_metadata = metadata

            except (ValueError, PermissionError) as error:
                st.error(str(error))

            except Exception as error:
                st.error(f"Evidence search failed: {error}")

    # Display retrieved evidence metadata.
    metadata = st.session_state.get("evidence_metadata")

    if metadata:
        st.divider()
        st.subheader("Evidence Details")

        col1, col2 = st.columns(2)

        with col1:
            st.write("**Evidence Number:**", metadata["evidence_number"])
            st.write("**Case Number:**", metadata["case_number"])
            st.write("**Original Filename:**", metadata["original_filename"])
            st.write("**File Size:**", f'{metadata["file_size"]} bytes')
            st.write("**File Type:**", metadata["file_type"])

        with col2:
            st.write("**Collected By:**", format_kenya_time(metadata["collected_by"]))
            st.write("**Collected At:**", format_kenya_time(metadata["collected_at"]))
            st.write("**Status:**", metadata["status"])
            st.write("**Created At:**", format_kenya_time(metadata["created_at"]))

        st.write("**Description:**", metadata["details"] or "No description provided.")

        st.write("**SHA-256 Hash:**")
        st.code(metadata["sha256"])

        # Download interface.
        if has_permission(user, "download_evidence"):

            if st.button("Prepare Evidence Download"):
                try:
                    filename, file_data, file_type = download_evidence(
                        metadata["evidence_number"], user
                    )

                    st.session_state.download_data = {
                        "filename": filename,
                        "data": file_data,
                        "file_type": file_type,
                    }

                    st.success("Evidence prepared for download.")

                except (ValueError, PermissionError, FileNotFoundError) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Download preparation failed: {error}")

            download_data = st.session_state.get("download_data")

            if download_data:
                st.download_button(
                    label=":material/download: Download Evidence",
                    data=download_data["data"],
                    file_name=download_data["filename"],
                    mime=download_data["file_type"],
                    use_container_width=True,
                )


def integrity_verification(user):
    st.title(":material/shield: Evidence Integrity Verification")

    if not has_permission(user, "verify_integrity"):
        st.error("You do not have permission to verify evidence integrity.")
        return

    st.write(
        "Verify whether an evidence file still matches "
        "its originally registered SHA-256 hash."
    )

    evidence_number = st.text_input(
        "Enter Evidence Number",
        key="integrity_evidence_number",
        placeholder="EVD-2026-005",
    )

    if st.button("Verify Evidence Integrity"):

        if not evidence_number.strip():
            st.warning("Please enter an evidence number.")

        else:
            try:
                result = verify_evidence(evidence_number.strip(), user)

                st.subheader("Verification Report")

                if result["status"] == "VERIFIED":
                    st.success("INTEGRITY VERIFIED")

                elif result["status"] == "COMPROMISED":
                    st.error("INTEGRITY COMPROMISED")

                else:
                    st.warning(f"VERIFICATION {result['status']}")

                st.write(f"**Evidence Number:** {result['evidence_number']}")
                st.write(f"**Examiner:** {result['examiner']}")
                st.write(f"**Result:** {result['message']}")

                st.divider()

                st.write("**Local File Verification**")
                st.write(f"Status: {result['local_status']}")

                st.write("**Blockchain Verification**")
                st.write(f"Status: {result['blockchain_status']}")

                if result["original_hash"]:
                    st.write("**Registered SHA-256:**")
                    st.code(result["original_hash"])

                if result["current_hash"]:
                    st.write("**Calculated SHA-256:**")
                    st.code(result["current_hash"])

            except PermissionError as error:
                st.error(str(error))

            except Exception as error:
                st.error(f"Integrity verification failed: {error}")


def demo_testing_tools_page(user):
    st.title(":material/science: Demo / Testing Tools")

    if user.get("role") != "ADMIN":
        st.error("Access denied. Administrator privileges required.")
        return

    st.warning(
        "Demonstration environment only. " "These tools modify test evidence files."
    )

    project_root = Path(__file__).resolve().parent
    backup_directory = project_root / "storage" / ".demo_backups"

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        records = connection.execute("""
            SELECT id, evidence_number, filepath
            FROM evidence
            WHERE evidence_number LIKE 'EVD-BC-TEST-%'
            ORDER BY evidence_number
        """).fetchall()
    finally:
        connection.close()

    if not records:
        st.info("No designated demo evidence records were found.")
        return

    evidence_options = {
       number: {"id": evidence_id, "filepath": filepath}
       for evidence_id, number, filepath in records
     }

    selected_evidence = st.selectbox(
      "Select test evidence", options=list(evidence_options.keys())
     )

    selected_record = evidence_options[selected_evidence]
    evidence_id = selected_record["id"]
    stored_path = selected_record["filepath"]
    evidence_path = (project_root / stored_path).resolve()
    backup_path = backup_directory / f"{selected_evidence}.backup"

    if not evidence_path.is_relative_to(project_root):
        st.error("Invalid evidence file path.")
        return

    if not evidence_path.is_file():
        st.error("The selected evidence file does not exist.")
        return

    st.write(f"**Selected evidence:** {selected_evidence}")
    st.write(f"**File:** {evidence_path.name}")

    if not backup_path.is_file():
        st.info("Integrity status: NOT BACKED UP")

    elif filecmp.cmp(evidence_path, backup_path, shallow=False):
        st.success("Integrity status: ORIGINAL — File matches its backup.")

    else:
        st.error("Integrity status: MODIFIED — File differs from its backup.")

    st.divider()

    st.subheader("Simulate Evidence Tampering")

    st.write(
        "This appends a harmless test marker to the selected file. "
        "The original file is backed up first."
    )

    if st.button("Simulate Tampering", type="primary", use_container_width=True):
        try:
            backup_directory.mkdir(parents=True, exist_ok=True)

            if not backup_path.exists():
                shutil.copy2(evidence_path, backup_path)

            if not filecmp.cmp(evidence_path, backup_path, shallow=False):
                st.warning(
                    "This evidence is already modified. "
                    "Restore the original before simulating tampering again."
                )
            else:
                with evidence_path.open("ab") as file:
                    file.write(b"\nDEMS DEMONSTRATION: FILE MODIFIED\n")

                record_audit_event(
                    username=user["username"],
                    action="DEMO_TAMPERING_SIMULATED",
                    resource_type="EVIDENCE",
                    resource_id=evidence_id,
                    details=f"Tampering simulation performed on {selected_evidence}.",
                    outcome="SUCCESS",
                )

                st.success("Test modification applied successfully.")

        except Exception as error:
            st.error(f"Could not simulate tampering: {error}")

    st.divider()

    st.subheader("Restore Original Evidence")

    if backup_path.is_file():
        st.success("Original backup is available.")

        if st.button("Restore Original", use_container_width=True):
            try:
                shutil.copy2(backup_path, evidence_path)

                record_audit_event(
                    username=user["username"],
                    action="DEMO_EVIDENCE_RESTORED",
                    resource_type="EVIDENCE",
                    resource_id=evidence_id,
                    details=(
                        f"Original evidence restored for " f"{selected_evidence}."
                    ),
                    outcome="SUCCESS",
                )

                st.success("Original evidence restored successfully.")

            except Exception as error:
                st.error(f"Could not restore evidence: {error}")

    else:
        st.info("No backup exists yet. Simulate tampering first.")


def chain_of_custody(user):
    st.title(":material/account_tree: Chain of Custody")

    action_permissions = {
        "COLLECTED": "manage_custody",
        "REGISTERED": "register_evidence",
        "ACCESSED": "access_evidence",
        "TRANSFERRED": "manage_custody",
        "ANALYSED": "analyse_evidence",
        "INTEGRITY_VERIFIED": "verify_integrity",
        "ARCHIVED": "manage_custody",
    }

    available_actions = [
        action
        for action, permission in action_permissions.items()
        if has_permission(user, permission)
    ]

    # Record custody events.
    if available_actions:
        st.subheader("Record Custody Event")

        with st.form("record_custody_form"):

            custody_evidence_number = st.text_input(
                "Evidence Number", placeholder="EVD-2026-005"
            )

            custody_action = st.selectbox("Custody Action", available_actions)

            custody_description = st.text_area("Event Description")

            custody_submitted = st.form_submit_button("Record Custody Event")

        if custody_submitted:

            if not custody_evidence_number.strip():
                st.warning("Please enter an evidence number.")

            else:
                try:
                    event_hash = record_custody_event(
                        custody_evidence_number.strip(),
                        user,
                        custody_action,
                        custody_description.strip(),
                    )

                    st.success("Custody event recorded successfully!")

                    st.write("**Action:**", custody_action)
                    st.write("**Event Hash:**")
                    st.code(event_hash)

                except (ValueError, PermissionError) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Could not record custody event: {error}")

    # View custody history.
    if has_permission(user, "access_evidence") or has_permission(
        user, "review_records"
    ):
        st.divider()
        st.subheader("View Custody History")

        history_evidence_number = st.text_input(
            "Evidence Number to Review",
            key="history_evidence_number",
            placeholder="EVD-2026-005",
        )

        if st.button("View Custody History"):

            if not history_evidence_number.strip():
                st.warning("Please enter an evidence number.")

            else:
                try:
                    history = show_custody_history(
                        history_evidence_number.strip(), user
                    )

                    if history:
                        history_data = [
                            {
                                "Action": event[0],
                                "Performed By": event[1],
                                "Timestamp (EAT)": format_kenya_time(event[2]),
                                "Description": event[3],
                                "Evidence Hash": event[4],
                                "Previous Hash": event[5],
                                "Event Hash": event[6],
                            }
                            for event in history
                        ]

                        st.dataframe(
                            history_data, use_container_width=True, hide_index=True
                        )

                    else:
                        st.info("No custody events recorded for this evidence.")

                except (ValueError, PermissionError) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(f"Could not retrieve custody history: {error}")


def case_activity(user):
    st.title(":material/history: Case Activity History")

    if not (
        has_permission(user, "manage_cases") or has_permission(user, "review_records")
    ):
        st.error("You do not have permission to view case activity.")
        return

    st.write("Review recorded actions and events associated with a case.")

    activity_case_number = st.text_input(
        "Enter Case Number to Review", key="activity_case_number"
    )

    if st.button("View Activity"):

        if not activity_case_number.strip():
            st.warning("Please enter a case number.")

        else:
            try:
                activity = get_case_activity(activity_case_number.strip(), user)

                if activity:
                    activity_data = [
                        {
                            "Username": event[0],
                            "Action": event[1],
                            "Details": event[2],
                            "Timestamp (EAT)": format_kenya_time(event[3]),
                            "Outcome": event[4],
                        }
                        for event in activity
                    ]

                    st.dataframe(
                        activity_data, use_container_width=True, hide_index=True
                    )

                else:
                    st.info("No activity recorded for this case.")

            except (ValueError, PermissionError) as error:
                st.error(str(error))

            except Exception as error:
                st.error(f"Could not retrieve activity: {error}")


def help_centre(user):
    st.title("Help & FAQ")
    st.write(
        "Welcome to the DEMS Help Centre. "
        "Find guidance on using the Digital Evidence Management System."
    )

    st.divider()

    st.subheader("Getting Started")

    with st.expander("How do I log in to DEMS?"):
        st.write(
            "Enter your registered username and password on the login page. "
            "Your account must be approved and active before you can access the system."
        )

    with st.expander("Why can't I log in after registering?"):
        st.write(
            "Newly registered accounts require administrator approval. "
            "You will not be able to log in while your account is pending approval."
        )

    with st.expander("Why do different users see different features?"):
        st.write(
            "DEMS uses role-based access control. Your available features depend "
            "on your assigned role and permissions."
        )

    st.divider()
    st.subheader("Case Management")

    with st.expander("How do I create a case?"):
        st.write(
            "Open Case Management, complete the case details and submit the form. "
            "The case will then appear in the existing cases list."
        )

    with st.expander("Can I change a case's status?"):
        st.write(
            "Users with the appropriate permissions can update a case's status "
            "through the Case Management page."
        )

    st.divider()
    st.subheader("Evidence Management")

    with st.expander("How do I register digital evidence?"):
        st.write(
            "Open Evidence Registration, select the associated case, enter an "
            "evidence number, choose the file category, upload the file and "
            "provide its details."
        )

    with st.expander("What happens when evidence is registered?"):
        st.write(
            "DEMS stores the uploaded file, calculates its SHA-256 hash and "
            "records its details in the database."
        )

    with st.expander("What is a SHA-256 hash?"):
        st.write(
            "A SHA-256 hash is a fixed-length digital fingerprint calculated "
            "from data. Even a small change to a file will normally produce "
            "a different hash."
        )

    with st.expander("How do I verify evidence integrity?"):
        st.write(
            "Open Integrity Verification and select the evidence record. "
            "The system checks the stored evidence against its recorded hash "
            "to help identify changes to the file."
        )

    st.divider()
    st.subheader("Chain of Custody")

    with st.expander("What is chain of custody?"):
        st.write(
            "Chain of custody is the documented history of evidence. It records "
            "events such as collection, registration, access and transfer."
        )

    with st.expander("Does DEMS currently use blockchain?"):
        st.write(
            "The current prototype uses a hash-linked chain of custody records. "
            "This is not yet a full blockchain implementation. The blockchain "
            "component is a planned part of the project."
        )

    st.divider()
    st.subheader("Troubleshooting")

    with st.expander("Why can't I access a particular module?"):
        st.write(
            "Your account may not have the required permission. Contact the "
            "system administrator if you believe you should have access."
        )

    with st.expander("What should I do if something goes wrong?"):
        st.write(
            "Record the error message and the action you were performing. "
            "Contact the system administrator for assistance."
        )

    st.divider()
    st.caption("DEMS | Digital Evidence Management System")


def case_assignments_page(user):
    st.title("Case Assignments")
    st.caption("Assign approved personnel to investigation cases.")

    try:
        cases = get_all_cases(user)
        users = get_users(user, account_status="APPROVED")

        # Only show active, approved users.
        users = [account for account in users if account["is_active"] == 1]

        if not cases:
            st.info("There are no cases available.")
            return

        # Search cases.
        case_search = st.text_input(
            "Search cases",
            placeholder="Enter a case number or title...",
            key="assignment_case_search",
        )

        filtered_cases = [
            case
            for case in cases
            if (
                case_search.lower() in case[1].lower()
                or case_search.lower() in case[2].lower()
            )
        ]

        if not filtered_cases:
            st.warning("No cases match your search.")
            return

        case_options = {f"{case[1]} — {case[2]}": case[1] for case in filtered_cases}

        selected_case_label = st.selectbox("Select case", list(case_options.keys()))

        selected_case_number = case_options[selected_case_label]

        st.divider()
        st.subheader("Assign a user")

        # Select assignment role.
        assignment_roles = ["INVESTIGATOR", "FORENSIC EXAMINER", "PROSECUTOR"]

        selected_role = st.selectbox(
            "Assignment role", assignment_roles, key="assignment_role_filter"
        )

        # Search users.
        user_search = st.text_input(
            "Search users",
            placeholder="Search by full name or username...",
            key="assignment_user_search",
        )

        eligible_users = [
            account
            for account in users
            if (
                account["role"] == selected_role
                and (
                    user_search.lower() in account["full_name"].lower()
                    or user_search.lower() in account["username"].lower()
                )
            )
        ]

        if eligible_users:
            user_options = {
                f'{account["full_name"]} ({account["username"]})': account["username"]
                for account in eligible_users
            }

            with st.form("case_assignment_form"):
                selected_user_label = st.selectbox(
                    "Select user", list(user_options.keys())
                )

                submitted = st.form_submit_button("Assign user", type="primary")

            if submitted:
                try:
                    assignment_id = assign_user_to_case(
                        selected_case_number,
                        user_options[selected_user_label],
                        selected_role,
                        user,
                    )

                    st.success(
                        f"User assigned successfully. "
                        f"Assignment ID: {assignment_id}"
                    )
                    st.rerun()

                except Exception as error:
                    st.error(f"Assignment failed: {error}")

        else:
            st.info(f"No active approved {selected_role} users " f"match your search.")

        # Display current assignments.
        st.divider()
        st.subheader("Current case assignments")

        assignments = get_case_assignments(selected_case_number, user)

        if assignments:
            assignment_data = [
                {
                    "Username": row[1],
                    "Full Name": row[2],
                    "Role": row[3],
                    "Assigned At": format_kenya_time(row[4]),
                    "Status": row[5],
                }
                for row in assignments
            ]

            st.dataframe(assignment_data, use_container_width=True, hide_index=True)
        else:
            st.info("No users have been assigned to this case yet.")

    except Exception as error:
        st.error(f"Unable to load case assignments: {error}")


def navigate_to_page(page):
    st.session_state["navigation"] = page


def apply_custom_styles():
    st.markdown(
        """
        <style>

        /* =====================================
           THEME-AWARE COLOUR SYSTEM
        ===================================== */

        .stApp {
            background-color: var(--background-color);
            color: var(--text-color);
        }

        [data-testid="stAppViewContainer"] {
            background-color: var(--background-color);
        }

        /* Main typography */
        .stApp h1,
        .stApp h2,
        .stApp h3,
        .stApp p,
        .stApp li,
        .stApp label {
            color: var(--text-color);
        }

        .stApp h1 {
            font-size: 34px !important;
            font-weight: 700 !important;
        }

        .stApp h2 {
            font-size: 26px !important;
            font-weight: 650 !important;
        }

        .stApp h3 {
            font-size: 21px !important;
            font-weight: 600 !important;
        }

        /* Captions */
        [data-testid="stCaptionContainer"] {
            color: var(--text-color);
            opacity: 0.75;
            font-size: 15px !important;
        }

        /* =====================================
           SIDEBAR - CONSISTENT NAVY BRANDING
        ===================================== */

        [data-testid="stSidebar"] {
            background-color: #0B1F3A;
        }

        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] label,
        [data-testid="stSidebar"] span,
        [data-testid="stSidebar"] h1,
        [data-testid="stSidebar"] h2,
        [data-testid="stSidebar"] h3 {
            color: #F1F5F9;
        }

        [data-testid="stSidebar"] [data-testid="stRadio"] {
            padding-top: 12px;
        }

        [data-testid="stSidebar"] [data-testid="stRadio"] label {
            font-size: 17px !important;
            padding: 10px 12px;
            border-radius: 8px;
        }

        /* =====================================
           METRIC CARDS
        ===================================== */

        [data-testid="stMetric"] {
            background-color: var(--secondary-background-color);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 18px;
            box-shadow: 0 2px 5px rgba(0, 0, 0, 0.04);
        }

        [data-testid="stMetricLabel"],
        [data-testid="stMetricValue"] {
            color: var(--text-color);
        }

        [data-testid="stMetricValue"] {
            font-size: 34px !important;
            font-weight: 700 !important;
        }

        [data-testid="stMetricLabel"] {
            font-size: 16px !important;
        }

        /* =====================================
           BUTTONS
        ===================================== */

        .stButton > button {
            background-color: var(--secondary-background-color);
            color: var(--text-color);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            font-size: 16px !important;
            font-weight: 600;
            min-height: 42px;
        }

        .stButton > button:hover {
            border-color: #3B82F6;
            color: #3B82F6;
        }

        /* =====================================
           INPUTS
        ===================================== */

        .stTextInput input,
        .stTextArea textarea,
        .stNumberInput input {
            background-color: var(--secondary-background-color);
            color: var(--text-color);
        }

        /* =====================================
           TABLES AND DIVIDERS
        ===================================== */

        [data-testid="stDataFrame"] {
            border: 1px solid var(--border-color);
            border-radius: 10px;
        }

        hr {
            border-color: var(--border-color);
        }
        
        /* =====================================
         SIDEBAR NAVIGATION POLISH
        ===================================== */

        /* Navigation item spacing */
        [data-testid="stSidebar"] [data-testid="stRadio"] label {
               display: flex;
               align-items: center;
               padding: 12px 14px !important;
               margin: 4px 0;
               border-radius: 9px;
               transition: background-color 0.2s ease;
        }

        /* Hover effect */
        [data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
              background-color: rgba(96, 165, 250, 0.14);
        }

        /* Selected navigation item */
        

        /* Navigation text */
        [data-testid="stSidebar"] [data-testid="stRadio"] p {
             font-size: 16px !important;
        }

        /* =====================================
        LAYOUT AND SCREEN FIT
        ===================================== */

        /* Reduce unnecessary top whitespace */
        [data-testid="stMainBlockContainer"] {
            padding-top: 1.5rem !important;
            padding-bottom: 2rem !important;
        }

        /* Make sidebar navigation more compact */
        [data-testid="stSidebar"] [data-testid="stRadio"] label {
             padding: 7px 10px !important;
             margin: 2px 0 !important;
             border-radius: 8px;
        }

        /* Slightly reduce navigation text */
        [data-testid="stSidebar"] [data-testid="stRadio"] p {
             font-size: 15px !important;
        }

        /* Compact sidebar navigation */
        [data-testid="stSidebar"] [data-testid="stRadio"] {
        padding-top: 2px !important;
        }

        [data-testid="stSidebar"] [data-testid="stRadio"] label {
            display: flex;
            align-items: center;
            padding: 5px 10px !important;
            margin: 1px 0 !important;
            border-radius: 8px;
            min-height: 36px;
        }

        [data-testid="stSidebar"] [data-testid="stRadio"] p {
             font-size: 14px !important;
             margin: 0 !important;
        }

        </style>
    """,
        unsafe_allow_html=True,
    )


def forensic_examination_page(user):
    st.title("Forensic Examination")
    st.write("Create and manage forensic examinations of registered digital evidence.")

    # ==========================================
    # LOAD DASHBOARD DATA
    # ==========================================

    try:
        examinations = get_examinations(user)
        draft_reports = get_draft_forensic_reports(user)
        reportable_examinations = get_reportable_examinations(user)

        examiner_examinations = [
            exam for exam in examinations if exam[4] == user["username"]
        ]

        active_examinations = [
            exam for exam in examiner_examinations if exam[5] == "IN_PROGRESS"
        ]

        completed_examinations = [
            exam for exam in examiner_examinations if exam[5] == "COMPLETED"
        ]

        revision_reports = []

        for exam in examiner_examinations:
            report = get_report_for_examination(exam[0], user)

            if report and report[2] == "REVISION_REQUESTED":
                revision_reports.append(report)

    except Exception as error:
        st.error(f"Could not load examiner dashboard: {error}")
        return

    # ==========================================
    # WORKSPACE STATE
    # ==========================================

    if "examiner_workspace" not in st.session_state:
        st.session_state["examiner_workspace"] = None

    workspace = st.session_state["examiner_workspace"]

    workspace_titles = {
        "examinations": "Examinations",
        "findings": "Examination Findings",
        "generation": "Report Generation",
        "drafts": "Draft Reports",
        "revisions": "Returned Reports — Revisions",
        "completed": "Completed Examinations",
        "reports": "Forensic Reports",
        "reportable": "Reportable Examinations",
    }

    # ==========================================
    # WORKSPACE DASHBOARD (KPI CARDS)
    # ==========================================

    if workspace is None:

        st.divider()
        st.subheader("Examination Dashboard")
        st.caption("Select a workspace to manage examinations and forensic reports.")

        workspace_cards = [
            {
                "title": "Examinations",
                "description": "View and create examinations",
                "key": "examinations",
                "count": len(examiner_examinations),
                "icon": "📁",
                "color": "#3157B7",
            },
            {
                "title": "Findings",
                "description": "Record and review findings",
                "key": "findings",
                "count": "View",
                "icon": "🔬",
                "color": "#21845B",
            },
            {
                "title": "Report Generation",
                "description": "Generate forensic reports",
                "key": "generation",
                "count": "Create",
                "icon": "📄",
                "color": "#7652B5",
            },
            {
                "title": "Draft Reports",
                "description": "Preview and submit reports",
                "key": "drafts",
                "count": len(draft_reports),
                "icon": "🗂️",
                "color": "#B7791F",
            },
            {
                "title": "Revisions",
                "description": "Address prosecutor feedback",
                "key": "revisions",
                "count": len(revision_reports),
                "icon": "↻",
                "color": "#2877A8",
            },
            {
                "title": "Completed",
                "description": "Manage examination completion",
                "key": "completed",
                "count": len(completed_examinations),
                "icon": "✓",
                "color": "#21845B",
            },
            {
                "title": "Forensic Reports",
                "description": "View existing reports",
                "key": "reports",
                "count": "View",
                "icon": "▤",
                "color": "#7652B5",
            },
            {
                "title": "Reportable",
                "description": "Examinations ready for reporting",
                "key": "reportable",
                "count": len(reportable_examinations),
                "icon": "◈",
                "color": "#B7791F",
            },
        ]

        # CSS styling for clickable KPI cards (matches the DEMS dashboard design).
        st.markdown(
            """
            <style>
            /* ---- Card look ---- */
            .kpi-card {
                display: flex;
                align-items: center;
                gap: 16px;
                background: #FFFFFF;
                border: 1px solid #E5E7EB;
                border-radius: 14px;
                padding: 18px 20px;
                min-height: 112px;
                box-shadow: 0 1px 3px rgba(16, 24, 40, 0.08);
                transition: box-shadow 0.15s ease, transform 0.15s ease,
                            border-color 0.15s ease;
            }
            .kpi-icon {
                width: 56px;
                height: 56px;
                min-width: 56px;
                border-radius: 14px;
                display: flex;
                align-items: center;
                justify-content: center;
                font-size: 26px;
                font-weight: 700;
            }
            .kpi-text {
                flex: 1;
                min-width: 0;
            }
            .kpi-label {
                font-size: 15px;
                font-weight: 600;
                color: #1F2937;
                line-height: 1.3;
            }
            .kpi-value {
                font-size: 32px;
                font-weight: 800;
                color: #111827;
                line-height: 1.15;
                letter-spacing: -0.02em;
                margin: 2px 0 4px 0;
            }
            .kpi-value-text {
                font-size: 22px;
                font-weight: 700;
                letter-spacing: 0;
                margin: 6px 0 6px 0;
            }
            .kpi-caption {
                font-size: 13px;
                color: #6B7280;
                line-height: 1.4;
            }
            .kpi-arrow {
                font-size: 28px;
                color: #9CA3AF;
                line-height: 1;
            }

            /* ---- Make the whole card clickable ---- */
            div[class*="st-key-exam_card_"] {
                position: relative;
                gap: 0;
            }
            div[class*="st-key-exam_card_"] .stElementContainer:has(button),
            div[class*="st-key-exam_card_"] .element-container:has(button) {
                position: absolute;
                inset: 0;
                z-index: 5;
            }
            div[class*="st-key-exam_card_"] [data-testid="stButton"],
            div[class*="st-key-exam_card_"] button {
                width: 100%;
                height: 100%;
            }
            div[class*="st-key-exam_card_"] button {
                opacity: 0;
                cursor: pointer;
            }
            div[class*="st-key-exam_card_"]:hover .kpi-card {
                border-color: #7895C8;
                box-shadow: 0 6px 16px rgba(16, 24, 40, 0.12);
                transform: translateY(-2px);
            }
            </style>
            """,
            unsafe_allow_html=True,
        )

        # Render four cards per row.
        for row_start in range(0, len(workspace_cards), 4):
            columns = st.columns(4, gap="medium")

            for column, card in zip(
                columns,
                workspace_cards[row_start : row_start + 4],
            ):
                with column:
                    card_key = card["key"]
                    card_color = card["color"]

                    # Numbers use the large style; words like "View" use a
                    # smaller style in the card's accent colour.
                    if isinstance(card["count"], int):
                        value_html = f'<div class="kpi-value">{card["count"]}</div>'
                    else:
                        value_html = (
                            f'<div class="kpi-value kpi-value-text" '
                            f'style="color:{card_color};">{card["count"]}</div>'
                        )

                    with st.container(key=f"exam_card_{card_key}"):
                        st.markdown(
                            f'<div class="kpi-card">'
                            f'<div class="kpi-icon" '
                            f'style="background:{card_color}1A;color:{card_color};">'
                            f'{card["icon"]}</div>'
                            f'<div class="kpi-text">'
                            f'<div class="kpi-label">{card["title"]}</div>'
                            f"{value_html}"
                            f'<div class="kpi-caption">{card["description"]}</div>'
                            f"</div>"
                            f'<div class="kpi-arrow">›</div>'
                            f"</div>",
                            unsafe_allow_html=True,
                        )

                        # Invisible button stretched over the whole card.
                        if st.button(
                            f"Open {card['title']}",
                            key=f"exam_open_{card_key}",
                            use_container_width=True,
                        ):
                            st.session_state["examiner_workspace"] = card_key
                            st.rerun()

        st.divider()
        st.info("Select a workspace above to get started.")
        return

    # ==========================================
    # SELECTED WORKSPACE PAGE
    # ==========================================

    if st.button("← Back to Dashboard", key="exam_back_dashboard"):
        st.session_state["examiner_workspace"] = None
        st.rerun()

    st.caption(f"Examination Dashboard  ›  {workspace_titles[workspace]}")
    st.subheader(workspace_titles[workspace])

    st.divider()

    # ==========================================
    # 1. EXAMINATIONS
    # ==========================================

    if workspace == "examinations":

        st.subheader("Existing Examinations")

        try:
            if examiner_examinations:
                for examination in examiner_examinations:
                    (
                        examination_id,
                        case_number,
                        evidence_number,
                        title,
                        examiner,
                        status,
                        created_at,
                    ) = examination

                    with st.expander(f"{title} — {status}"):
                        st.write(f"**Examination ID:** {examination_id}")
                        st.write(f"**Case:** {case_number}")
                        st.write(f"**Evidence:** {evidence_number}")
                        st.write(f"**Examiner:** {examiner}")
                        st.write(f"**Created:** {format_kenya_time(created_at)}")
            else:
                st.info("No examinations found.")

        except Exception as error:
            st.error(f"Could not load examinations: {error}")

        st.divider()
        st.subheader("Create New Examination")

        case_number = None
        evidence_number = None
        case_options = {}
        evidence_options = {}

        try:
            assigned_cases = get_assigned_forensic_cases(user)

            case_options = {
                f"{case[0]} — {case[1]}": case[0] for case in assigned_cases
            }

            selected_case = st.selectbox(
                "Search and select Case",
                options=list(case_options.keys()),
                index=None,
                placeholder="Type to search cases...",
                key="examination_case",
            )

            case_number = case_options[selected_case] if selected_case else None

            if case_number:
                case_evidence = get_evidence_for_case(case_number, user)

                evidence_options = {
                    f"{item[0]} — {item[1]}": item[0] for item in case_evidence
                }

            selected_evidence = st.selectbox(
                "Search and select Evidence",
                options=list(evidence_options.keys()),
                index=None,
                placeholder="Select a case first, then search evidence...",
                disabled=not case_number or not evidence_options,
                key="examination_evidence",
            )

            evidence_number = (
                evidence_options[selected_evidence] if selected_evidence else None
            )

            if case_number and not evidence_options:
                st.warning("No registered evidence was found for this case.")

        except Exception as error:
            st.error(f"Could not load cases or evidence: {error}")

        with st.form("create_examination_form"):

            examination_title = st.text_input("Examination Title")
            examination_scope = st.text_area("Examination Scope")
            objective = st.text_area("Examination Objective")
            methods = st.text_area("Methods Used")
            tools_used = st.text_area("Tools Used")
            procedure = st.text_area("Examination Procedure")

            submitted = st.form_submit_button(
                "Create Examination",
                use_container_width=True,
            )

        if submitted:
            if not case_number or not evidence_number:
                st.error("Please select both a case and its evidence.")

            elif not examination_title.strip():
                st.error("Please provide an examination title.")

            else:
                try:
                    examination_id = create_examination(
                        case_number,
                        evidence_number,
                        examination_title,
                        examination_scope,
                        objective,
                        methods,
                        tools_used,
                        procedure,
                        user,
                    )

                    st.success(
                        f"Examination created successfully. "
                        f"Examination ID: {examination_id}"
                    )
                    st.rerun()

                except Exception as error:
                    st.error(str(error))

    # ==========================================
    # 2. FINDINGS
    # ==========================================

    elif workspace == "findings":

        st.subheader("Record Examination Findings")

        try:
            if active_examinations:

                examination_options = {
                    f"{exam[0]} - {exam[3]} ({exam[2]})": exam[0]
                    for exam in active_examinations
                }

                with st.form("record_finding_form"):

                    selected_examination = st.selectbox(
                        "Search and select examination",
                        options=list(examination_options.keys()),
                        index=None,
                        placeholder="Type to search examinations...",
                    )

                    finding_title = st.text_input(
                        "Finding Title",
                        placeholder="e.g. Deleted document recovered",
                    )

                    finding_details = st.text_area(
                        "Finding Details",
                        placeholder=(
                            "Describe the observation, analysis and results..."
                        ),
                    )

                    finding_submitted = st.form_submit_button(
                        "Save Finding",
                        use_container_width=True,
                    )

                if finding_submitted:
                    if not selected_examination:
                        st.error("Please select an examination.")

                    elif not finding_title.strip() or not finding_details.strip():
                        st.error("Please provide both a finding title and details.")

                    else:
                        try:
                            examination_id = examination_options[selected_examination]

                            finding_id = add_examination_finding(
                                examination_id,
                                finding_title,
                                finding_details,
                                user,
                            )

                            st.success(
                                f"Finding recorded successfully. "
                                f"Finding ID: {finding_id}"
                            )
                            st.rerun()

                        except Exception as error:
                            st.error(str(error))

            else:
                st.info(
                    "You have no examinations currently in progress. "
                    "Create an examination before recording findings."
                )

        except Exception as error:
            st.error(f"Could not load examinations: {error}")

        st.divider()
        st.subheader("Existing Examination Findings")

        try:
            if examiner_examinations:

                examination_options = {
                    f"{exam[0]} - {exam[3]} ({exam[2]})": exam[0]
                    for exam in examiner_examinations
                }

                selected_examination = st.selectbox(
                    "Choose an examination to view its findings",
                    options=list(examination_options.keys()),
                    index=None,
                    placeholder="Search examinations...",
                    key="view_findings_examination",
                )

                if selected_examination:
                    examination_id = examination_options[selected_examination]

                    findings = get_examination_findings(
                        examination_id,
                        user,
                    )

                    search_query = st.text_input(
                        "Search findings",
                        placeholder="Search by finding title or details...",
                        key="finding_search",
                    )

                    if search_query:
                        findings = [
                            finding
                            for finding in findings
                            if search_query.lower() in finding[1].lower()
                            or search_query.lower() in finding[2].lower()
                        ]

                    if findings:
                        st.caption(f"{len(findings)} finding(s) found")

                        for finding in findings:
                            (
                                finding_id,
                                finding_title,
                                finding_details,
                                created_at,
                            ) = finding

                            with st.expander(finding_title):
                                st.write(f"**Finding ID:** {finding_id}")
                                st.write(finding_details)
                                st.caption(f"Recorded: {format_kenya_time(created_at)}")
                    else:
                        st.info("No matching findings found.")

            else:
                st.info("No examinations are available.")

        except Exception as error:
            st.error(f"Could not retrieve findings: {error}")

    # ==========================================
    # 3. COMPLETE EXAMINATIONS
    # ==========================================

    elif workspace == "completed":

        st.subheader("Complete Examination")

        try:
            if active_examinations:

                examination_options = {
                    f"{exam[0]} - {exam[3]} ({exam[2]})": exam[0]
                    for exam in active_examinations
                }

                selected_completion = st.selectbox(
                    "Search and select examination to complete",
                    options=list(examination_options.keys()),
                    index=None,
                    placeholder="Type to search examinations...",
                    key="complete_examination_select",
                )

                if selected_completion:

                    st.warning(
                        "Completing an examination will change its status "
                        "to COMPLETED. You will no longer be able to add findings."
                    )

                    if st.button(
                        "Complete Examination",
                        use_container_width=True,
                        type="primary",
                        key="complete_examination_button",
                    ):
                        examination_id = examination_options[selected_completion]

                        try:
                            complete_examination(examination_id, user)

                            st.success("Examination completed successfully.")
                            st.rerun()

                        except Exception as error:
                            st.error(str(error))

            else:
                st.info("You have no examinations currently in progress.")

            if completed_examinations:
                st.divider()
                st.subheader("Completed Examination Records")

                for exam in completed_examinations:
                    with st.expander(f"{exam[3]} — {exam[2]}"):
                        st.write(f"**Examination ID:** {exam[0]}")
                        st.write(f"**Case:** {exam[1]}")
                        st.write(f"**Status:** {exam[5]}")

        except Exception as error:
            st.error(f"Could not load examinations: {error}")

    # ==========================================
    # 4. REPORT GENERATION
    # ==========================================

    elif workspace == "generation":

        st.subheader("Generate Forensic Report")

        try:
            if reportable_examinations:

                examination_options = {
                    f"{exam[0]} - {exam[3]} ({exam[2]})": exam[0]
                    for exam in reportable_examinations
                }

                selected_report_examination = st.selectbox(
                    "Search and select completed examination",
                    options=list(examination_options.keys()),
                    index=None,
                    placeholder="Search examinations...",
                    key="report_examination",
                )

                if selected_report_examination:

                    with st.form("create_forensic_report_form"):

                        findings_summary = st.text_area(
                            "Findings Summary",
                            placeholder=(
                                "Summarise the important examination findings..."
                            ),
                        )

                        limitations = st.text_area(
                            "Limitations",
                            placeholder="Describe any limitations encountered...",
                        )

                        conclusion = st.text_area(
                            "Conclusion",
                            placeholder=(
                                "State the conclusions supported by the examination..."
                            ),
                        )

                        report_submitted = st.form_submit_button(
                            "Create Forensic Report",
                            use_container_width=True,
                        )

                    if report_submitted:
                        try:
                            examination_id = examination_options[
                                selected_report_examination
                            ]

                            report = create_forensic_report(
                                examination_id,
                                findings_summary,
                                limitations,
                                conclusion,
                                user,
                            )

                            st.success(
                                f"Report created successfully! "
                                f"Reference: {report['report_reference']} "
                                f"| Version: {report['version']} "
                                f"| Status: {report['status']}"
                            )
                            st.rerun()

                        except Exception as error:
                            st.error(str(error))

            else:
                st.info(
                    "No completed examinations are available for report generation."
                )

        except Exception as error:
            st.error(f"Could not load examinations: {error}")

    # ==========================================
    # 5. REVISIONS
    # ==========================================

    elif workspace == "revisions":

        st.subheader("Revise Returned Forensic Reports")

        try:
            revision_options = {}

            for exam in examiner_examinations:
                report = get_report_for_examination(exam[0], user)

                if report and report[2] == "REVISION_REQUESTED":
                    label = f"{report[1]} — {exam[3]}"
                    revision_options[label] = report[0]

            if revision_options:

                selected_revision = st.selectbox(
                    "Search and select a report requiring revision",
                    options=list(revision_options.keys()),
                    index=None,
                    placeholder="Search returned reports...",
                    key="revision_report_select",
                )

                if selected_revision:
                    report_id = revision_options[selected_revision]
                    report_data = get_forensic_report(report_id, user)
                    report_version = report_data["version"]

                    st.markdown("### Prosecutor Feedback")

                    reviews = get_report_review_comments(report_id, user)

                    if reviews:
                        for review in reviews:
                            with st.expander(
                                f"Version {review['version_number']} — "
                                f"{review['decision']} — {review['username']}"
                            ):
                                st.write(review["comments"])
                                st.caption(
                                    f"Reviewed: "
                                    f"{format_kenya_time(review['reviewed_at'])}"
                                )
                    else:
                        st.info("No review comments were found.")

                    if report_version:
                        st.markdown("### Revise Report")

                        with st.form(f"revise_report_form_{report_id}"):

                            revised_findings = st.text_area(
                                "Findings Summary",
                                value=report_version[1],
                                key=f"revise_findings_{report_id}",
                            )

                            revised_limitations = st.text_area(
                                "Limitations",
                                value=report_version[2],
                                key=f"revise_limitations_{report_id}",
                            )

                            revised_conclusion = st.text_area(
                                "Conclusion",
                                value=report_version[3],
                                key=f"revise_conclusion_{report_id}",
                            )

                            revision_submitted = st.form_submit_button(
                                "Save Revised Report",
                                type="primary",
                                use_container_width=True,
                            )

                        if revision_submitted:
                            try:
                                revised_report = revise_forensic_report(
                                    report_id,
                                    revised_findings,
                                    revised_limitations,
                                    revised_conclusion,
                                    user,
                                )

                                st.success(
                                    f"Report revised successfully. "
                                    f"New version: {revised_report['version']}"
                                )
                                st.rerun()

                            except Exception as error:
                                st.error(f"Could not revise report: {error}")
                    else:
                        st.warning("The current report version could not be found.")

            else:
                st.info("There are no reports currently awaiting revision.")

        except Exception as error:
            st.error(f"Could not load returned reports: {error}")

    # ==========================================
    # 6. DRAFT REPORTS
    # ==========================================

    elif workspace == "drafts":

        st.subheader("Draft Reports")

        try:
            if draft_reports:

                report_options = {
                    f"{report[1]} — {report[6]} ({report[4]})": report[0]
                    for report in draft_reports
                }

                selected_draft = st.selectbox(
                    "Search and select a draft report",
                    options=list(report_options.keys()),
                    index=None,
                    placeholder="Search your draft reports...",
                    key="examiner_draft_report_select",
                )

                if selected_draft:
                    report_id = report_options[selected_draft]
                    report_data = get_forensic_report(report_id, user)

                    st.markdown("### Report Preview")

                    st.write(
                        f"**Report Reference:** " f"{report_data['report_reference']}"
                    )
                    st.write(
                        f"**Case:** {report_data['case_number']} — "
                        f"{report_data['case_title']}"
                    )
                    st.write(f"**Evidence:** {report_data['evidence_number']}")
                    st.write(f"**Examination:** " f"{report_data['examination_title']}")
                    st.write(
                        f"**Current Version:** " f"{report_data['current_version']}"
                    )

                    version = report_data["version"]

                    if version:
                        with st.expander("Preview report contents"):
                            st.markdown("**Findings Summary**")
                            st.write(version[1])

                            st.markdown("**Limitations**")
                            st.write(version[2])

                            st.markdown("**Conclusion**")
                            st.write(version[3])

                    st.warning(
                        "Once submitted, this report will be available "
                        "to the assigned prosecutor for review."
                    )

                    if st.button(
                        "Submit for Prosecutor Review",
                        type="primary",
                        key="submit_for_prosecutor_review",
                    ):
                        try:
                            submit_forensic_report(report_id, user)

                            st.success(
                                "Forensic report successfully submitted "
                                "for prosecutor review."
                            )
                            st.rerun()

                        except Exception as error:
                            st.error(f"Submission failed: {error}")

            else:
                st.info("You have no draft forensic reports available for submission.")

        except Exception as error:
            st.error(f"Could not load draft reports: {error}")

    # ==========================================
    # 7. VIEW FORENSIC REPORTS
    # ==========================================

    elif workspace == "reports":

        st.subheader("View Forensic Reports")

        try:
            report_options = {}

            for exam in examiner_examinations:
                report = get_report_for_examination(exam[0], user)

                if report:
                    report_options[f"{exam[0]} - {exam[3]} ({exam[2]})"] = report[0]

            if report_options:

                selected_report = st.selectbox(
                    "Search examinations with reports",
                    options=list(report_options.keys()),
                    index=None,
                    placeholder="Search examinations...",
                    key="forensic_viewer_report_select",
                )

                if selected_report:
                    report_id = report_options[selected_report]
                    report_data = get_forensic_report(report_id, user)

                    st.markdown(
                        f"**Report Reference:** " f"{report_data['report_reference']}"
                    )
                    st.markdown(f"**Status:** {report_data['status']}")
                    st.markdown(f"**Version:** {report_data['current_version']}")

                    version = report_data["version"]

                    if version:
                        st.markdown("### Findings Summary")
                        st.write(version[1])

                        st.markdown("### Limitations")
                        st.write(version[2])

                        st.markdown("### Conclusion")
                        st.write(version[3])

                        st.caption(
                            f"Version created: " f"{format_kenya_time(version[4])}"
                        )

            else:
                st.info("You have no examinations with existing reports.")

        except Exception as error:
            st.error(f"Could not load forensic reports: {error}")

    # ==========================================
    # 8. REPORTABLE EXAMINATIONS
    # ==========================================

    elif workspace == "reportable":

        st.subheader("Examinations Ready for Reporting")

        if reportable_examinations:
            st.caption(
                f"{len(reportable_examinations)} completed examination(s) "
                f"are waiting for a forensic report."
            )

            for exam in reportable_examinations:
                with st.expander(f"{exam[3]} — {exam[2]}"):
                    st.write(f"**Examination ID:** {exam[0]}")
                    st.write(f"**Evidence:** {exam[2]}")

            st.divider()

            if st.button(
                "Go to Report Generation",
                type="primary",
                use_container_width=True,
                key="reportable_to_generation",
            ):
                st.session_state["examiner_workspace"] = "generation"
                st.rerun()

        else:
            st.info("No completed examinations are waiting for a forensic report.")


def court_documentation_page(user):
    st.title("Court Documentation")
    st.write("Prepare case evidence documentation for court proceedings.")

    try:
        cases = get_authorized_cases(user)

        if not cases:
            st.info("No cases are currently available for court documentation.")
            return

        case_options = {f"{case[1]} — {case[2]} ({case[3]})": case[1] for case in cases}

        selected_case = st.selectbox(
            "Search and select a case",
            options=list(case_options.keys()),
            index=None,
            placeholder="Search cases...",
            key="court_documentation_case",
        )

        if selected_case:
            case_number = case_options[selected_case]
            st.success(f"Selected case: {case_number}")

            connection = sqlite3.connect(DATABASE_PATH)

            try:
                case = get_case_information(connection, case_number)

                if not case:
                    st.error("The selected case could not be found.")
                    return

                case_id = case[0]
                evidence = get_case_evidence(connection, case_id)

                st.subheader("Registered Evidence")

                if evidence:
                    st.write(f"Total evidence items: {len(evidence)}")

                    for item in evidence:
                        st.write(f"**{item[1]}** — {item[2]}")
                else:
                    st.info("No evidence has been registered for this case.")

            finally:
                connection.close()

            # ==========================================
            # CASE EVIDENCE REPORT
            # ==========================================

            st.divider()
            st.subheader("Generate Case Evidence Report")

            if st.button("Generate PDF Report", key="generate_court_report"):
                try:
                    report_data = generate_report_data(case_number, user)

                    with tempfile.TemporaryDirectory() as temp_dir:
                        output_path = (
                            Path(temp_dir) / f"{case_number}_evidence_report.pdf"
                        )

                        create_court_report_pdf(report_data, output_path, user)

                        with open(output_path, "rb") as pdf_file:
                            pdf_bytes = pdf_file.read()

                    st.session_state["court_report_pdf"] = pdf_bytes
                    st.session_state["court_report_case"] = case_number

                    st.success("PDF report generated successfully.")

                except Exception as error:
                    st.error(str(error))

            if (
                st.session_state.get("court_report_pdf")
                and st.session_state.get("court_report_case") == case_number
            ):
                st.download_button(
                    "Download Case Evidence Report",
                    data=st.session_state["court_report_pdf"],
                    file_name=f"{case_number}_evidence_report.pdf",
                    mime="application/pdf",
                    key="download_court_report",
                )

            # ==========================================
            # SECTION 106B CERTIFICATE
            # ==========================================

            st.divider()
            st.subheader("Section 106B Certificate")

            if not evidence:
                st.info(
                    "Register evidence for this case before creating "
                    "a Section 106B certificate."
                )
            else:
                evidence_options = {
                    f"{item[1]} — {item[2]}": item[0] for item in evidence
                }

                with st.form("section_106b_certificate_form"):

                    st.markdown("**Electronic record information**")

                    selected_evidence = st.multiselect(
                        "Select evidence records",
                        options=list(evidence_options.keys()),
                        help="Select one or more records belonging to this case.",
                    )

                    record_description = st.text_area(
                        "Description of electronic record"
                    )

                    production_method = st.text_area(
                        "Method used to produce the electronic record"
                    )

                    production_date = st.text_input("Date of production")

                    produced_by = st.text_input("Produced by")

                    st.markdown("**Device particulars**")

                    device_type = st.text_input("Device type")

                    device_make_model = st.text_input(
                        "Device make and model (optional)"
                    )

                    device_serial_number = st.text_input(
                        "Device serial number (optional)"
                    )

                    device_details = st.text_area(
                        "Additional device details (optional)"
                    )

                    operational_conditions = st.text_area(
                        "Conditions of operation of the device"
                    )

                    st.markdown("**Responsible person**")

                    responsible_person_name = st.text_input(
                        "Responsible person's full name"
                    )

                    responsible_person_position = st.text_input(
                        "Position or designation"
                    )

                    responsible_person_organisation = st.text_input(
                        "Organisation (optional)"
                    )

                    responsibility_basis = st.text_area(
                        "Basis of responsibility for the device or relevant activities"
                    )

                    submitted = st.form_submit_button("Create Section 106B Draft")

                if submitted:
                    try:
                        if not selected_evidence:
                            st.error("Select at least one evidence record.")
                        else:
                            evidence_ids = [
                                evidence_options[label] for label in selected_evidence
                            ]

                            result = create_section_106b_certificate(
                                authenticated_user=user,
                                evidence_ids=evidence_ids,
                                record_description=record_description,
                                production_method=production_method,
                                device_type=device_type,
                                operational_conditions=operational_conditions,
                                responsible_person_name=responsible_person_name,
                                responsible_person_position=responsible_person_position,
                                responsibility_basis=responsibility_basis,
                                production_date=production_date or None,
                                produced_by=produced_by or None,
                                device_make_model=device_make_model or None,
                                device_serial_number=device_serial_number or None,
                                device_details=device_details or None,
                                responsible_person_organisation=(
                                    responsible_person_organisation or None
                                ),
                            )

                            st.session_state["section_106b_created"] = result

                            st.success(
                                f"Draft created successfully: "
                                f"{result['certificate_reference']}"
                            )

                    except Exception as error:
                        st.error(str(error))

            # ==========================================
            # EXISTING SECTION 106B CERTIFICATES
            # ==========================================

            st.divider()
            st.subheader("Existing Section 106B Certificates")

            try:
                certificates = get_case_certificates(user, case_id)

                if certificates:
                    for certificate in certificates:
                        certificate_id = certificate[0]
                        reference = certificate[1]
                        status = certificate[2]
                        responsible_person = certificate[3]

                        with st.expander(f"{reference} — {status}"):
                            st.write(
                                f"**Responsible person:** " f"{responsible_person}"
                            )
                            if status == "DRAFT":
                                st.warning(
                                    "This certificate is awaiting system verification."
                                )

                                verification_notes = st.text_area(
                                    "Verification notes",
                                    key=f"106b_verification_notes_{certificate_id}",
                                    placeholder="Record what you checked before verifying this certificate.",
                                )

                            if st.button(
                                "Verify Certificate",
                                key=f"verify_106b_{certificate_id}",
                            ):
                                try:
                                    verify_result = verify_section_106b_certificate(
                                        authenticated_user=user,
                                        certificate_id=certificate_id,
                                        verification_notes=verification_notes,
                                    )

                                    st.success(
                                        f"Certificate {verify_result['certificate_reference']} "
                                        "verified successfully."
                                    )

                                    st.rerun()

                                except Exception as error:
                                    st.error(str(error))

                            elif status == "VERIFIED":
                                st.success("System verification completed.")

                            elif status == "SIGNED":
                                st.success("Certificate marked as signed.")

                            elif status == "SUPERSEDED":
                                st.info("This certificate has been superseded.")

                            if st.button(
                                "Generate Certificate PDF",
                                key=f"generate_106b_pdf_{certificate_id}",
                            ):
                                try:
                                    with tempfile.TemporaryDirectory() as temp_dir:
                                        output_path = (
                                            Path(temp_dir) / f"{reference}.pdf"
                                        )

                                        create_section_106b_certificate_pdf(
                                            user, certificate_id, output_path
                                        )

                                        with open(output_path, "rb") as pdf_file:
                                            pdf_bytes = pdf_file.read()

                                    st.session_state[
                                        f"section_106b_pdf_{certificate_id}"
                                    ] = pdf_bytes

                                    st.success("Certificate PDF generated.")

                                except Exception as error:
                                    st.error(str(error))

                            pdf_bytes = st.session_state.get(
                                f"section_106b_pdf_{certificate_id}"
                            )

                            if pdf_bytes:
                                st.download_button(
                                    "Download Section 106B Certificate",
                                    data=pdf_bytes,
                                    file_name=f"{reference}.pdf",
                                    mime="application/pdf",
                                    key=f"download_106b_pdf_{certificate_id}",
                                )
                else:
                    st.info(
                        "No Section 106B certificates have been created "
                        "for this case yet."
                    )

            except Exception as error:
                st.error(str(error))

    except Exception as error:
        st.error(str(error))


def prosecutor_dashboard_page(user):
    st.title("Forensic Report Review")
    st.write(
        "Review submitted forensic reports and access " "previously reviewed reports."
    )

    # Load report data for the dashboard
    try:
        pending_reports = get_submitted_reports(user)
        reviewed_reports = get_reviewed_reports(user)

    except Exception as error:
        st.error(f"Could not load report data: {error}")
        return

    # Calculate KPI values from actual database records
    approved_reports = [
        report for report in reviewed_reports if report[6] == "APPROVED"
    ]

    revision_requests = [
        report for report in reviewed_reports if report[6] == "REVISION_REQUESTED"
    ]

    # Remember the selected workspace
    if "prosecutor_workspace" not in st.session_state:
        st.session_state["prosecutor_workspace"] = None

    workspace = st.session_state["prosecutor_workspace"]

    workspace_titles = {
        "pending": "Pending Reviews",
        "reviewed": "Reviewed Reports",
        "approved": "Approved Reports",
        "revisions": "Revision Requests",
    }

    # ==========================================
    # KPI DASHBOARD
    # ==========================================

    if workspace is None:

        st.divider()
        st.subheader("Review Dashboard")
        st.caption("Select a card to open its workspace.")

        def count_caption(count, phrase):
            """Build a caption such as 'Reports awaiting review'."""
            noun = "Report" if count == 1 else "Reports"
            return f"{noun} {phrase}"

        kpi_cards = [
            {
                "title": "Pending Reviews",
                "description": count_caption(len(pending_reports), "awaiting review"),
                "key": "pending",
                "count": len(pending_reports),
                "icon": "◎",
                "color": "#3157B7",
            },
            {
                "title": "Reviewed Reports",
                "description": count_caption(len(reviewed_reports), "reviewed"),
                "key": "reviewed",
                "count": len(reviewed_reports),
                "icon": "▤",
                "color": "#7652B5",
            },
            {
                "title": "Approved Reports",
                "description": count_caption(len(approved_reports), "approved"),
                "key": "approved",
                "count": len(approved_reports),
                "icon": "✓",
                "color": "#21845B",
            },
            {
                "title": "Revision Requests",
                "description": count_caption(
                    len(revision_requests), "sent back for revision"
                ),
                "key": "revisions",
                "count": len(revision_requests),
                "icon": "↻",
                "color": "#B7791F",
            },
        ]

        # Each card is a real Streamlit button styled to look like the DEMS
        # dashboard cards, so it is clickable without any overlay tricks.
        card_css = """
        <style>
        div[class*="st-key-pros_card_"] button {
            position: relative;
            width: 100%;
            height: 112px;
            min-height: 112px;
            padding: 18px 84px 18px 92px;
            justify-content: flex-start;
            text-align: left;
            background: #FFFFFF !important;
            border: 1px solid #E5E7EB !important;
            border-radius: 14px;
            box-shadow: 0 1px 3px rgba(16, 24, 40, 0.08);
            transition: box-shadow 0.15s ease, transform 0.15s ease,
                        border-color 0.15s ease;
        }

        div[class*="st-key-pros_card_"] button:hover,
        div[class*="st-key-pros_card_"] button:focus,
        div[class*="st-key-pros_card_"] button:active {
            background: #FAFBFE !important;
            box-shadow: 0 6px 16px rgba(16, 24, 40, 0.12);
            transform: translateY(-2px);
        }

        div[class*="st-key-pros_card_"] button [data-testid="stMarkdownContainer"] {
            width: 100%;
            text-align: left;
        }

        div[class*="st-key-pros_card_"] button p {
            margin: 0 !important;
            text-align: left;
            line-height: 1.3;
        }

        /* Line 1: title */
        div[class*="st-key-pros_card_"] button p:first-of-type {
            font-size: 16px;
            font-weight: 600;
            color: #1F2937 !important;
        }

        /* Line 2: caption */
        div[class*="st-key-pros_card_"] button p:last-of-type {
            font-size: 13px;
            font-weight: 400;
            color: #6B7280 !important;
            margin-top: 4px !important;
        }

        /* Icon tile */
        div[class*="st-key-pros_card_"] button::before {
            position: absolute;
            left: 20px;
            top: 50%;
            transform: translateY(-50%);
            width: 56px;
            height: 56px;
            border-radius: 14px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 26px;
            line-height: 1;
        }

        /* Count (large number on the right) */
        div[class*="st-key-pros_card_"] button::after {
            position: absolute;
            right: 24px;
            top: 50%;
            transform: translateY(-50%);
            font-size: 36px;
            font-weight: 800;
            line-height: 1;
            letter-spacing: -0.02em;
        }
        """

        # Per-card icon and accent colour.
        for card in kpi_cards:
            card_css += (
                f'div[class*="st-key-pros_card_{card["key"]}"] button::before {{ '
                f'content: "{card["icon"]}"; background: {card["color"]}1A; '
                f'color: {card["color"]} !important; font-weight: 700; }}\n'
                f'div[class*="st-key-pros_card_{card["key"]}"] button:hover {{ '
                f'border-color: {card["color"]} !important; }}\n'
                f'div[class*="st-key-pros_card_{card["key"]}"] button::after {{ '
                f'content: "{card["count"]}"; '
                f'color: {card["color"] if card["count"] else "#9CA3AF"} '
                f"!important; }}\n"
            )

        card_css += "</style>"

        st.markdown(card_css, unsafe_allow_html=True)

        # Render the four cards in one row.
        columns = st.columns(4, gap="medium")

        for column, card in zip(columns, kpi_cards):
            with column:
                card_label = f"{card['title']}\n\n{card['description']}"

                if st.button(
                    card_label,
                    key=f"pros_card_{card['key']}",
                    use_container_width=True,
                ):
                    st.session_state["prosecutor_workspace"] = card["key"]
                    st.rerun()

        st.divider()
        st.info("Select a dashboard card above to open its workspace.")
        return

    # ==========================================
    # SELECTED WORKSPACE PAGE
    # ==========================================

    if st.button("← Back to Dashboard", key="prosecutor_back_dashboard"):
        st.session_state["prosecutor_workspace"] = None
        st.rerun()

    st.caption(f"Review Dashboard  ›  {workspace_titles[workspace]}")

    st.divider()

    # ==========================================
    # PENDING REPORTS WORKSPACE
    # ==========================================

    if workspace == "pending":

        st.subheader("Reports Awaiting Review")

        if pending_reports:
            report_options = {
                f"{report[1]} — {report[2]} ({report[6]})": report[0]
                for report in pending_reports
            }

            selected_report = st.selectbox(
                "Search and select a report",
                options=list(report_options.keys()),
                index=None,
                placeholder="Search reports by reference or case...",
                key="prosecutor_report_select",
            )

            if selected_report:
                report_id = report_options[selected_report]
                report_data = get_forensic_report(report_id, user)

                st.divider()
                st.subheader("Report Overview")

                col1, col2 = st.columns(2)

                with col1:
                    st.write("**Report Reference**")
                    st.write(report_data["report_reference"])

                    st.write("**Case Number**")
                    st.write(report_data["case_number"])

                    st.write("**Evidence Number**")
                    st.write(report_data["evidence_number"])

                with col2:
                    st.write("**Case Title**")
                    st.write(report_data["case_title"])

                    st.write("**Examiner**")
                    st.write(report_data.get("examiner", "Not available"))

                    st.write("**Report Version**")
                    st.write(report_data["current_version"])

                version = report_data["version"]

                if version:
                    st.subheader("Examination Report")

                    st.markdown("### Findings Summary")
                    st.write(version[1])

                    st.markdown("### Limitations")
                    st.write(version[2])

                    st.markdown("### Conclusion")
                    st.write(version[3])

                    st.caption(f"Version created: " f"{format_kenya_time(version[4])}")

                st.divider()
                st.subheader("Prosecutor Review Decision")

                with st.form("prosecutor_review_form"):
                    decision = st.radio(
                        "Select your review decision",
                        options=["APPROVED", "REVISION_REQUESTED"],
                        format_func=lambda value: (
                            "Approve Report"
                            if value == "APPROVED"
                            else "Request Revisions"
                        ),
                        key="prosecutor_review_decision",
                    )

                    comments = st.text_area(
                        "Review Comments",
                        placeholder="Explain your decision and provide feedback...",
                        height=150,
                        key="prosecutor_review_comments",
                    )

                    review_submitted = st.form_submit_button(
                        "Submit Review Decision",
                        type="primary",
                        use_container_width=True,
                    )

                if review_submitted:
                    if not comments.strip():
                        st.error("Review comments are required.")
                    else:
                        try:
                            review_forensic_report(report_id, decision, comments, user)

                            st.success("Review decision submitted successfully.")
                            st.rerun()

                        except Exception as error:
                            st.error(f"Could not submit review: {error}")

        else:
            st.info("There are no submitted reports awaiting review.")

    # ==========================================
    # REVIEWED / APPROVED / REVISION WORKSPACE
    # ==========================================

    elif workspace in ("reviewed", "approved", "revisions"):

        if workspace == "approved":
            st.subheader("Approved Reports")
            reports_to_display = approved_reports

        elif workspace == "revisions":
            st.subheader("Reports Requiring Revisions")
            reports_to_display = revision_requests

        else:
            st.subheader("Previously Reviewed Reports")
            reports_to_display = reviewed_reports

        if reports_to_display:
            reviewed_options = {
                f"{report[1]} — {report[2]} ({report[6]})": report[0]
                for report in reports_to_display
            }

            selected_reviewed = st.selectbox(
                "Search and select a report",
                options=list(reviewed_options.keys()),
                index=None,
                placeholder="Search reviewed reports...",
                key="prosecutor_reviewed_report_select",
            )

            if selected_reviewed:
                reviewed_id = reviewed_options[selected_reviewed]
                reviewed_data = get_forensic_report(reviewed_id, user)

                st.divider()
                st.markdown("### Report Overview")

                col1, col2 = st.columns(2)

                with col1:
                    st.write("**Report Reference**")
                    st.write(reviewed_data["report_reference"])

                    st.write("**Case Number**")
                    st.write(reviewed_data["case_number"])

                    st.write("**Evidence Number**")
                    st.write(reviewed_data["evidence_number"])

                with col2:
                    st.write("**Case Title**")
                    st.write(reviewed_data["case_title"])

                    st.write("**Examiner**")
                    st.write(reviewed_data.get("examiner", "Not available"))

                    st.write("**Current Version**")
                    st.write(reviewed_data["current_version"])

                st.write("**Status**")
                st.write(reviewed_data["status"])

                reviewed_version = reviewed_data["version"]

                if reviewed_version:
                    st.markdown("### Report Contents")

                    st.markdown("**Findings Summary**")
                    st.write(reviewed_version[1])

                    st.markdown("**Limitations**")
                    st.write(reviewed_version[2])

                    st.markdown("**Conclusion**")
                    st.write(reviewed_version[3])

                st.divider()
                st.markdown("### Prosecutor Review History")

                review_history = get_report_review_history(reviewed_id, user)

                if review_history:
                    for review in review_history:
                        with st.expander(
                            f"Version {review['version_number']} — "
                            f"{review['decision']} — "
                            f"{review['prosecutor']}"
                        ):
                            st.markdown("**Review Comments**")
                            st.write(review["comments"])

                            st.caption(
                                f"Reviewed: "
                                f"{format_kenya_time(review['reviewed_at'])}"
                            )
                else:
                    st.info("No review history is available for this report.")

        else:
            st.info("There are no reports in this category.")


def dashboard():
    apply_custom_styles()
    user = st.session_state.authenticated_user
    role = user["role"]

    # Sidebar branding
    st.sidebar.markdown(
        """
        <div style="
            display:flex;
            align-items:center;
            gap:12px;
            padding:8px 5px 16px 5px;
        ">
            <div style="
                background:#2563EB;
                width:48px;
                height:48px;
                border-radius:13px;
                display:flex;
                align-items:center;
                justify-content:center;
                font-size:25px;
            ">⚖</div>
            <div>
                <div style="font-size:24px;font-weight:750;color:white;">
                    DEMS
                </div>
                <div style="font-size:12px;color:#CBD5E1;">
                    Digital Evidence<br>Management System
                </div>
            </div>
        </div>
    """,
        unsafe_allow_html=True,
    )

    # Navigation pages
    pages = [":material/dashboard: Dashboard", ":material/help_outline: Help & FAQ"]

    if has_permission(user, "manage_cases"):
        pages.append(":material/folder: Case Management")

    if has_permission(user, "register_evidence"):
        pages.append(":material/upload_file: Evidence Registration")

    if has_permission(user, "access_evidence"):
        pages.append(":material/search: Evidence Access")

    if has_permission(user, "verify_integrity"):
        pages.append(":material/shield: Integrity Verification")

    if has_permission(user, "analyse_evidence"):
        pages.append(":material/biotech: Forensic Examination")

    if has_permission(user, "review_forensic_reports"):
        pages.append(":material/gavel: Report Review")

    if has_permission(user, "prepare_court_documents"):
        pages.append(":material/description: Court Documentation")

    if (
        has_permission(user, "manage_custody")
        or has_permission(user, "access_evidence")
        or has_permission(user, "review_records")
    ):
        pages.append(":material/account_tree: Chain of Custody")

    if has_permission(user, "manage_cases") or has_permission(user, "review_records"):
        pages.append(":material/history: Case Activity")

    if has_permission(user, "manage_users"):
        pages.append(":material/group: User Management")
        pages.append(":material/assignment_ind: Case Assignments")

    if user["role"] == "ADMIN":
        pages.append(":material/science: Demo / Testing Tools")

    # Sidebar navigation
    selected_page = st.sidebar.radio("NAVIGATION", pages, key="navigation")

    # User profile
    st.sidebar.markdown("---")

    initials = "".join(part[0] for part in user["full_name"].split()[:2]).upper()

    st.sidebar.markdown(
        f"""
        <div style="
            display:flex;
            align-items:center;
            gap:12px;
            padding:12px 4px;
        ">
            <div style="
                background:#2563EB;
                color:white;
                width:42px;
                height:42px;
                border-radius:50%;
                display:flex;
                align-items:center;
                justify-content:center;
                font-weight:700;
            ">{initials}</div>
            <div>
                <div style="color:white;font-weight:650;">
                    {user["full_name"]}
                </div>
                <div style="color:#CBD5E1;font-size:12px;">
                    {role}
                </div>
            </div>
        </div>
    """,
        unsafe_allow_html=True,
    )

    if st.sidebar.button(
        ":material/logout: Sign Out", use_container_width=True, key="sidebar_sign_out"
    ):
        st.session_state.authenticated_user = None
        st.rerun()

    # Page routing
    if selected_page == ":material/group: User Management":
        user_management(user)
        return
    elif selected_page == ":material/assignment_ind: Case Assignments":
        case_assignments_page(user)
        return

    elif selected_page == ":material/folder: Case Management":
        case_management(user)
        return

    elif selected_page == ":material/upload_file: Evidence Registration":
        evidence_registration(user)
        return

    elif selected_page == ":material/search: Evidence Access":
        evidence_access(user)
        return

    elif selected_page == ":material/shield: Integrity Verification":
        integrity_verification(user)
        return

    elif selected_page == ":material/account_tree: Chain of Custody":
        chain_of_custody(user)
        return

    elif selected_page == ":material/history: Case Activity":
        case_activity(user)
        return

    elif selected_page == ":material/help_outline: Help & FAQ":
        help_centre(user)
        return
    elif selected_page == ":material/biotech: Forensic Examination":
        forensic_examination_page(user)
        return

    elif selected_page == ":material/gavel: Report Review":
        prosecutor_dashboard_page(user)
        return
    elif selected_page == ":material/description: Court Documentation":
        court_documentation_page(user)
        return

    elif selected_page == ":material/science: Demo / Testing Tools":
        demo_testing_tools_page(user)
        return

    # Dashboard is the default landing page.

    # Dashboard landing page
    st.title("DEMS Dashboard")

    st.write(f"Welcome back, **{user['full_name']}**")
    st.caption(f"Role: {role}")

    st.divider()

    # Retrieve live dashboard statistics
    try:
        stats = get_dashboard_statistics()

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric(
                label="Total Cases",
                value=stats["total_cases"],
                help="All registered cases",
            )

        with col2:
            st.metric(
                label="Open Cases",
                value=stats["open_cases"],
                help="Open and under-investigation cases",
            )

        with col3:
            st.metric(
                label="Closed Cases",
                value=stats["closed_cases"],
                help="Cases marked as closed",
            )

        with col4:
            st.metric(
                label="Evidence Records",
                value=stats["total_evidence"],
                help="All registered evidence records",
            )

    except Exception as error:
        st.error(f"Could not load dashboard statistics: {error}")

    st.divider()

    # Quick Access
    st.subheader("Quick Access")
    st.caption("Jump directly to a frequently used module.")

    quick_access = [
        (
            ":material/folder: Case Management",
            "Case Management",
            "Manage and track investigation cases.",
            "manage_cases",
        ),
        (
            ":material/upload_file: Evidence Registration",
            "Evidence Registration",
            "Register and upload digital evidence.",
            "register_evidence",
        ),
        (
            ":material/search: Evidence Access",
            "Evidence Access",
            "View and access registered evidence.",
            "access_evidence",
        ),
        (
            ":material/shield: Integrity Verification",
            "Integrity Verification",
            "Check evidence integrity using SHA-256.",
            "verify_integrity",
        ),
    ]

    available_shortcuts = [
        item for item in quick_access if has_permission(user, item[3])
    ]

    columns = st.columns(len(available_shortcuts))

    for column, (page_target, page_title, description, permission) in zip(
        columns, available_shortcuts
    ):
        with column:
            with st.container(border=True):
                st.markdown(f"### {page_title}")
                st.write(description)

                st.button(
                    "Open Module →",
                    key=f"quick_access_{permission}",
                    use_container_width=True,
                    on_click=navigate_to_page,
                    args=(page_target,),
                )

    # Recent Activity
    st.divider()
    st.subheader("Recent Activity")
    st.caption("The latest recorded actions in DEMS.")

    try:
        activities = get_recent_activity(user, limit=5)

        if activities:
            activity_rows = []

            for activity in activities:
                activity_rows.append(
                    {
                        "Date & Time": format_kenya_time(activity["timestamp"]),
                        "User": activity["username"],
                        "Action": activity["action"].replace("_", " ").title(),
                        "Resource": activity["resource_number"]
                        or activity["resource_type"]
                        or "—",
                        "Outcome": activity["outcome"],
                    }
                )

            st.dataframe(activity_rows, use_container_width=True, hide_index=True)
        else:
            st.info("No recent activity has been recorded yet.")

    except Exception as error:
        st.error(f"Could not load recent activity: {error}")


# Main application entry point.
if st.session_state.authenticated_user is None:
    login()
else:
    dashboard()
