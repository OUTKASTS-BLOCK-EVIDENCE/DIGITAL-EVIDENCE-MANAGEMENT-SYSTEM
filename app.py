import sqlite3
import tempfile
from pathlib import Path

import streamlit as st
from backend.cases import create_case, get_all_cases, update_case_status, get_case_activity
from backend.auth import(
   authenticate_user,
   has_permission,
   register_user, 
   AuthenticationError,
   get_users, 
   approve_user, 
   reject_user, 
   change_user_role,
   set_user_active)
from backend.dashboard import get_dashboard_statistics
from backend.evidence import register_evidence
from backend.access import get_evidence_metadata, download_evidence
from backend.integrity import verify_evidence
from backend.custody import record_custody_event, show_custody_history
from backend.time_utils import format_kenya_time
from backend.dashboard import get_recent_activity


# Page configuration
st.set_page_config(
    page_title="DEMS | Digital Evidence Management",
    page_icon="",
    layout="wide"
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

    roles = [
        "ADMIN",
        "INVESTIGATOR",
        "FORENSIC EXAMINER",
        "PROSECUTOR"
    ]

    login_tab, signup_tab = st.tabs(["Sign In", "Sign Up"])

    # ------------------------------------------
    # SIGN IN
    # ------------------------------------------

    with login_tab:

        st.subheader("Sign in to your account")

        with st.form("login_form"):

            username = st.text_input("Username")

            password = st.text_input(
                "Password",
                type="password"
            )

            selected_role = st.selectbox(
                "Select your assigned role",
                roles
            )

            submitted = st.form_submit_button(
                "Sign In",
                use_container_width=True
            )

        if submitted:

            if not username.strip() or not password:
                st.warning("Please enter your username and password.")

            else:
                try:
                    user = authenticate_user(
                        username.strip(),
                        password,
                        selected_role
                    )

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
            "New accounts require administrator approval "
            "before you can sign in."
        )

        with st.form("signup_form"):

            full_name = st.text_input("Full Name")

            new_username = st.text_input("Choose a Username")

            new_password = st.text_input(
                "Create Password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm Password",
                type="password"
            )

            requested_role = st.selectbox(
                "Select Requested Role",
                roles
            )

            signup_submitted = st.form_submit_button(
                "Create Account",
                use_container_width=True
            )

        if signup_submitted:

            if not full_name.strip() or not new_username.strip():
                st.warning("Please provide your full name and username.")

            elif new_password != confirm_password:
                st.error("Your passwords do not match.")

            elif len(new_password) < 12:
                st.error(
                    "Your password must contain at least 12 characters."
                )

            else:
                try:
                    registered = register_user(
                        new_username.strip(),
                        new_password,
                        full_name.strip(),
                        requested_role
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
        account for account in all_users
        if account["account_status"] == "PENDING"
    ]

    approved_users = [
        account for account in all_users
        if account["account_status"] == "APPROVED"
    ]

    deactivated_users = [
        account for account in all_users
        if account["account_status"] == "DEACTIVATED"
    ]

    rejected_users = [
        account for account in all_users
        if account["account_status"] == "REJECTED"
    ]

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Pending", len(pending_users))
    col2.metric("Approved", len(approved_users))
    col3.metric("Deactivated", len(deactivated_users))
    col4.metric("Rejected", len(rejected_users))

    st.divider()

    # Pending registrations
    st.subheader("Pending Registration Requests")

    if not pending_users:
        st.info("There are no pending registration requests.")
    else:
        for account in pending_users:
            with st.expander(
                f"{account['full_name']} — {account['username']}"
            ):
                st.write(f"**User ID:** {account['id']}")
                st.write(f"**Requested role:** {account['requested_role']}")
                st.write(f"**Registration date:** {account['created_at']}")

                with st.form(f"approve_form_{account['id']}"):
                    assigned_role = st.selectbox(
                        "Assign role",
                        roles,
                        index=(
                            roles.index(account["requested_role"])
                            if account["requested_role"] in roles
                            else roles.index("INVESTIGATOR")
                        ),
                        key=f"assigned_role_{account['id']}"
                    )

                    approve_clicked = st.form_submit_button(
                        "Approve Account",
                        use_container_width=True
                    )

                if approve_clicked:
                    try:
                        approve_user(
                            user,
                            account["id"],
                            assigned_role
                        )
                        st.success(
                            f"{account['username']} has been approved."
                        )
                        st.rerun()
                    except Exception as error:
                        st.error(f"Approval failed: {error}")

                with st.form(f"reject_form_{account['id']}"):
                    reject_clicked = st.form_submit_button(
                        "Reject Registration",
                        use_container_width=True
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

    if not approved_users and not deactivated_users:
        st.info("There are no existing approved accounts.")
    else:
        for account in approved_users + deactivated_users:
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
                                key=f"new_role_{account['id']}"
                            )

                            role_clicked = st.form_submit_button(
                                "Update Role"
                            )

                        if role_clicked:
                            try:
                                change_user_role(
                                    user,
                                    account["id"],
                                    new_role
                                )
                                st.success("User role updated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Role update failed: {error}")

                        with st.form(f"deactivate_form_{account['id']}"):
                            deactivate_clicked = st.form_submit_button(
                                "Deactivate Account",
                                use_container_width=True
                            )

                        if deactivate_clicked:
                            try:
                                set_user_active(
                                    user,
                                    account["id"],
                                    False
                                )
                                st.success("Account deactivated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Deactivation failed: {error}")

                elif account["account_status"] == "DEACTIVATED":
                    if is_self:
                        st.info("You cannot reactivate your own account here.")
                    else:
                        if st.button(
                            "Reactivate Account",
                            key=f"reactivate_{account['id']}"
                        ):
                            try:
                                set_user_active(
                                    user,
                                    account["id"],
                                    True
                                )
                                st.success("Account reactivated.")
                                st.rerun()
                            except Exception as error:
                                st.error(f"Reactivation failed: {error}")

    st.divider()

    # Rejected registrations are retained for record keeping
    st.subheader("Rejected Registrations")

    if rejected_users:
        st.dataframe(
            [
                {
                    "User ID": account["id"],
                    "Username": account["username"],
                    "Full Name": account["full_name"],
                    "Requested Role": account["requested_role"],
                    "Status": account["account_status"]
                }
                for account in rejected_users
            ],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("There are no rejected registrations.")




def case_management(user):
    st.title(":material/folder: Case Management")

    # Create a new case
    st.subheader("Create New Case")

    with st.form("create_case_form"):
        case_number = st.text_input(
            "Case Number",
            placeholder="CASE-2026-001"
        )

        title = st.text_input("Case Title")
        details = st.text_area("Case Description")

        submitted = st.form_submit_button("Create Case")

    if submitted:
        try:
            case_id = create_case(
                case_number,
                title,
                details,
                user
            )

            st.success(
                f"Case {case_number} created successfully! "
                f"Database ID: {case_id}"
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
                "ARCHIVED"
            ]

            # Search and filter controls
            col1, col2 = st.columns(2)

            with col1:
                search_query = st.text_input(
                    ":material/search: Search Cases",
                    placeholder="Search case number or title..."
                )

            with col2:
                selected_status = st.selectbox(
                    "Filter by Status",
                    ["ALL STATUSES"] + statuses
                )

            # Apply search and status filters
            filtered_cases = []

            for case in cases:
                matches_search = (
                    search_query.strip().lower() in
                    f"{case[1]} {case[2]}".lower()
                )

                matches_status = (
                    selected_status == "ALL STATUSES"
                    or case[4] == selected_status
                )

                if matches_search and matches_status:
                    filtered_cases.append(case)

            st.caption(
                f"Showing {len(filtered_cases)} of {len(cases)} cases"
            )

            if filtered_cases:

                case_data = [
                    {
                        "Case Number": case[1],
                        "Title": case[2],
                        "Description": case[3],
                        "Status": case[4],
                        "Created By": case[5],
                        "Created At": case[6]
                    }
                    for case in filtered_cases
                ]

                st.dataframe(
                    case_data,
                    use_container_width=True,
                    hide_index=True
                )

                # Update case status
                st.subheader("Update Case Status")

                case_options = {
                    f"{case[1]} — {case[2]}": case
                    for case in filtered_cases
                }

                with st.form("update_case_status_form"):

                    selected_case_label = st.selectbox(
                        "Select Case",
                        list(case_options.keys())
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
                        index=available_statuses.index(current_status)
                    )

                    update_submitted = st.form_submit_button(
                        "Update Status"
                    )

                if update_submitted:
                    try:
                        update_case_status(
                            selected_case[1],
                            new_status,
                            user
                        )

                        st.success(
                            f"Status updated for {selected_case[1]}."
                        )
                        st.rerun()

                    except (ValueError, PermissionError) as error:
                        st.error(str(error))

                    except Exception as error:
                        st.error(
                            f"Could not update status: {error}"
                        )

            else:
                st.info(
                    "No cases match your search or selected status."
                )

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
            "🔍 Search Cases",
            placeholder="Enter case number or title..."
        )

        matching_cases = [
            case for case in cases
            if search_query.strip().lower()
            in f"{case[1]} {case[2]}".lower()
        ]

        if not matching_cases:
            st.warning("No matching cases found.")
            return

        case_options = {
            f"{case[1]} — {case[2]}": case[1]
            for case in matching_cases
        }

        st.caption(
            f"Found {len(matching_cases)} matching case(s)."
        )

        # Supported evidence file categories
        file_types = {
            "Documents": [
                "pdf", "doc", "docx", "txt", "rtf"
            ],
            "Images": [
                "jpg", "jpeg", "png", "gif", "tiff", "bmp"
            ],
            "Audio": [
                "mp3", "wav", "m4a", "aac", "flac"
            ],
            "Video": [
                "mp4", "avi", "mov", "mkv", "wmv"
            ],
            "Archives": [
                "zip", "rar", "7z", "tar", "gz"
            ],
            "Forensic Files": [
                "e01", "dd", "img", "pcap", "pcapng",
                "evtx", "log"
            ]
        }

        with st.form("register_evidence_form"):

            evidence_number = st.text_input(
                "Evidence Number",
                placeholder="EVD-2026-005"
            )

            selected_case_label = st.selectbox(
                "Select Associated Case",
                list(case_options.keys())
            )

            selected_file_type = st.selectbox(
                "Select Evidence File Type",
                [
                    "Documents", "Images", "Audio", "Video",
                    "Archives", "Forensic Files", "All Supported"
                ]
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
                "Upload Evidence File",
                type=allowed_extensions
            )

            evidence_details = st.text_area(
                "Evidence Description"
            )

            registration_submitted = st.form_submit_button(
                "Register Evidence"
            )

        if registration_submitted:

            if not evidence_number.strip():
                st.warning("Please enter an evidence number.")

            elif uploaded_file is None:
                st.warning("Please upload an evidence file.")

            else:
                case_number = case_options[selected_case_label]

                try:
                    with tempfile.TemporaryDirectory() as temp_dir:

                        temp_file_path = (
                            Path(temp_dir)
                            / Path(uploaded_file.name).name
                        )

                        temp_file_path.write_bytes(
                            uploaded_file.getbuffer()
                        )

                        evidence_id = register_evidence(
                            evidence_number.strip(),
                            case_number,
                            user,
                            temp_file_path,
                            evidence_details.strip()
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
                    sqlite3.IntegrityError
                ) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(
                        f"Evidence registration failed: {error}"
                    )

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
        placeholder="EVD-2026-001"
    )

    if st.button("Search Evidence"):
        # Clear previous search and download results.
        st.session_state.pop("evidence_metadata", None)
        st.session_state.pop("download_data", None)

        if not evidence_number.strip():
            st.warning("Please enter an evidence number.")

        else:
            try:
                metadata = get_evidence_metadata(
                    evidence_number.strip(),
                    user
                )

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
            st.write("**Collected By:**", metadata["collected_by"])
            st.write(
                "**Collected At:**",
                format_kenya_time(metadata["collected_at"])
            )
            st.write("**Status:**", metadata["status"])
            st.write("**Created At:**", metadata["created_at"])

        st.write(
            "**Description:**",
            metadata["details"] or "No description provided."
        )

        st.write("**SHA-256 Hash:**")
        st.code(metadata["sha256"])

        # Download interface.
        if has_permission(user, "download_evidence"):

            if st.button("Prepare Evidence Download"):
                try:
                    filename, file_data, file_type = download_evidence(
                        metadata["evidence_number"],
                        user
                    )

                    st.session_state.download_data = {
                        "filename": filename,
                        "data": file_data,
                        "file_type": file_type
                    }

                    st.success("Evidence prepared for download.")

                except (
                    ValueError,
                    PermissionError,
                    FileNotFoundError
                ) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(
                        f"Download preparation failed: {error}"
                    )

            download_data = st.session_state.get("download_data")

            if download_data:
                st.download_button(
                    label=":material/download: Download Evidence",
                    data=download_data["data"],
                    file_name=download_data["filename"],
                    mime=download_data["file_type"],
                    use_container_width=True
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
        placeholder="EVD-2026-005"
    )

    if st.button("Verify Evidence Integrity"):

        if not evidence_number.strip():
            st.warning("Please enter an evidence number.")

        else:
            try:
                result = verify_evidence(
                    evidence_number.strip(),
                    user
                )

                if result:
                    st.success(
                        "INTEGRITY VERIFIED: "
                        "The file matches its registered SHA-256 hash."
                    )

                else:
                    st.error(
                        "INTEGRITY FAILURE: "
                        "The file is missing, the record was not found, "
                        "or its hash does not match."
                    )

            except PermissionError as error:
                st.error(str(error))

            except Exception as error:
                st.error(
                    f"Integrity verification failed: {error}"
                )



def chain_of_custody(user):
    st.title(":material/account_tree: Chain of Custody")

    action_permissions = {
        "COLLECTED": "manage_custody",
        "REGISTERED": "register_evidence",
        "ACCESSED": "access_evidence",
        "TRANSFERRED": "manage_custody",
        "ANALYSED": "analyse_evidence",
        "INTEGRITY_VERIFIED": "verify_integrity",
        "ARCHIVED": "manage_custody"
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
                "Evidence Number",
                placeholder="EVD-2026-005"
            )

            custody_action = st.selectbox(
                "Custody Action",
                available_actions
            )

            custody_description = st.text_area(
                "Event Description"
            )

            custody_submitted = st.form_submit_button(
                "Record Custody Event"
            )

        if custody_submitted:

            if not custody_evidence_number.strip():
                st.warning("Please enter an evidence number.")

            else:
                try:
                    event_hash = record_custody_event(
                        custody_evidence_number.strip(),
                        user,
                        custody_action,
                        custody_description.strip()
                    )

                    st.success(
                        "Custody event recorded successfully!"
                    )

                    st.write("**Action:**", custody_action)
                    st.write("**Event Hash:**")
                    st.code(event_hash)

                except (ValueError, PermissionError) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(
                        f"Could not record custody event: {error}"
                    )

    # View custody history.
    if (
        has_permission(user, "access_evidence")
        or has_permission(user, "review_records")
    ):
        st.divider()
        st.subheader("View Custody History")

        history_evidence_number = st.text_input(
            "Evidence Number to Review",
            key="history_evidence_number",
            placeholder="EVD-2026-005"
        )

        if st.button("View Custody History"):

            if not history_evidence_number.strip():
                st.warning("Please enter an evidence number.")

            else:
                try:
                    history = show_custody_history(
                        history_evidence_number.strip(),
                        user
                    )

                    if history:
                        history_data = [
                            {
                                "Action": event[0],
                                "Performed By": event[1],
                                "Timestamp (UTC)": event[2],
                                "Description": event[3],
                                "Evidence Hash": event[4],
                                "Previous Hash": event[5],
                                "Event Hash": event[6]
                            }
                            for event in history
                        ]

                        st.dataframe(
                            history_data,
                            use_container_width=True,
                            hide_index=True
                        )

                    else:
                        st.info(
                            "No custody events recorded for this evidence."
                        )

                except (ValueError, PermissionError) as error:
                    st.error(str(error))

                except Exception as error:
                    st.error(
                        f"Could not retrieve custody history: {error}"
                    )


def case_activity(user):
    st.title(":material/history: Case Activity History")

    if not (
        has_permission(user, "manage_cases")
        or has_permission(user, "review_records")
    ):
        st.error("You do not have permission to view case activity.")
        return

    st.write(
        "Review recorded actions and events associated with a case."
    )

    activity_case_number = st.text_input(
        "Enter Case Number to Review",
        key="activity_case_number"
    )

    if st.button("View Activity"):

        if not activity_case_number.strip():
            st.warning("Please enter a case number.")

        else:
            try:
                activity = get_case_activity(
                    activity_case_number.strip(),
                    user
                )

                if activity:
                    activity_data = [
                        {
                            "Username": event[0],
                            "Action": event[1],
                            "Details": event[2],
                            "Timestamp (UTC)": event[3],
                            "Outcome": event[4]
                        }
                        for event in activity
                    ]

                    st.dataframe(
                        activity_data,
                        use_container_width=True,
                        hide_index=True
                    )

                else:
                    st.info("No activity recorded for this case.")

            except (ValueError, PermissionError) as error:
                st.error(str(error))

            except Exception as error:
                st.error(
                    f"Could not retrieve activity: {error}"
                )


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


def navigate_to_page(page):
    st.session_state["navigation"] = page




def apply_custom_styles():
    st.markdown("""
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

        </style>
    """, unsafe_allow_html=True)


def dashboard():
    apply_custom_styles()
    user = st.session_state.authenticated_user
    role = user["role"]
    # Appearance settings
    apply_custom_styles()


   
    # Sidebar branding
    st.sidebar.markdown("""
        <div style="
            display:flex;
            align-items:center;
            gap:12px;
            padding:18px 5px 30px 5px;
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
    """, unsafe_allow_html=True)

    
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

    if (
       has_permission(user, "manage_custody")
       or has_permission(user, "access_evidence")
       or has_permission(user, "review_records")
):
       pages.append(":material/account_tree: Chain of Custody")

    if (
       has_permission(user, "manage_cases")
       or has_permission(user, "review_records")
):
       pages.append(":material/history: Case Activity")

    if has_permission(user, "manage_users"):
       pages.append(":material/group: User Management")


# Sidebar navigation
    selected_page = st.sidebar.radio(
    "NAVIGATION",
    pages,
    key="navigation"
)

# Page routing
    if selected_page == ":material/group: User Management":
       user_management(user)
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

# Dashboard is the default landing page.


    # User profile
    st.sidebar.markdown("---")

    initials = "".join(
        part[0] for part in user["full_name"].split()[:2]
    ).upper()

    st.sidebar.markdown(f"""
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
    """, unsafe_allow_html=True)

    if st.sidebar.button(
        ":material/logout: Sign Out",
        use_container_width=True,
        key="sidebar_sign_out"
    ):
        st.session_state.authenticated_user = None
        st.rerun()

    
    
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
                help="All registered cases"
            )

        with col2:
            st.metric(
                label="Open Cases",
                value=stats["open_cases"],
                help="Open and under-investigation cases"
            )

        with col3:
            st.metric(
                label="Closed Cases",
                value=stats["closed_cases"],
                help="Cases marked as closed"
            )

        with col4:
            st.metric(
                label="Evidence Records",
                value=stats["total_evidence"],
                help="All registered evidence records"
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
        "manage_cases"
    ),
    (
        ":material/upload_file: Evidence Registration",
        "Evidence Registration",
        "Register and upload digital evidence.",
        "register_evidence"
    ),
    (
        ":material/search: Evidence Access",
        "Evidence Access",
        "View and access registered evidence.",
        "access_evidence"
    ),
    (
        ":material/shield: Integrity Verification",
        "Integrity Verification",
        "Check evidence integrity using SHA-256.",
        "verify_integrity"
    )
    ]

    available_shortcuts = [
        item for item in quick_access
        if has_permission(user, item[3])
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
                args=(page_target,)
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
                activity_rows.append({
                    "Date & Time": activity["timestamp"],
                    "User": activity["username"],
                    "Action": activity["action"].replace("_", " ").title(),
                    "Resource": activity["resource_number"] or activity["resource_type"] or "—",
                    "Outcome": activity["outcome"]
                })

            st.dataframe(
                activity_rows,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No recent activity has been recorded yet.")

    except Exception as error:
        st.error(f"Could not load recent activity: {error}")



# Main application entry point.
if st.session_state.authenticated_user is None:
    login()
else:
    dashboard()