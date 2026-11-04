
from backend.auth import hash_password, verify_password
from backend.auth import register_user
from backend.auth import authenticate_user
from backend.auth import has_permission, authenticate_user

# password = "MyTestPassword123!"

# # Generate a stored password hash.
# stored_hash = hash_password(password)

# # Test the correct password.
# print("Correct password:", verify_password(password, stored_hash))

# # Test an incorrect password.
# print("Wrong password:", verify_password("WrongPassword123", stored_hash))




# register_user(
#     username="john_investigator",
#     password="SecureTestPassword123!",
#     full_name="John Investigator",
#     role="INVESTIGATOR"
# )



# user = authenticate_user(
#     "john_investigator",
#     "SecureTestPassword123!"
# )

# if user:
#     print("LOGIN SUCCESSFUL!")
#     print("Welcome:", user["full_name"])
#     print("Role:", user["role"])
# else:
#     print("LOGIN FAILED!")

# wrong_user = authenticate_user(
#     "john_investigator",
#     "WrongPassword123!"
# )

# print("Wrong password rejected:", wrong_user is None)




# user = authenticate_user(
#     "john_investigator",
#     "SecureTestPassword123!"
# )

# print(
#     "Can register evidence:",
#     has_permission(user, "register_evidence")
# )

# print(
#     "Can manage users:",
#     has_permission(user, "manage_users")
# )

# print(
#     "Can verify integrity:",
#     has_permission(user, "verify_integrity")
# )




register_user(
    username="john_reviewer",
    password="ReviewerTestPassword123!",
    full_name="John Reviewer",
    role="PROSECUTOR"
)
