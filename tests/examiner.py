from backend.auth import register_user

success = register_user(
    username="jane_examiner",
    password="ExaminerTestPassword123!",
    full_name="Jane Forensic Examiner",
    role="FORENSIC EXAMINER"
)

if success:
    print("Forensic examiner registered successfully!")
else:
    print("Registration failed.")