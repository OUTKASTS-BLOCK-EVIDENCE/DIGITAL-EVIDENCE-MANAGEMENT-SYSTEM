import sqlite3
from backend.database import DATABASE_PATH

connection = sqlite3.connect(DATABASE_PATH)

users = connection.execute("""
    SELECT id, username, role, is_active
    FROM users
""").fetchall()

for user in users:
    print(user)

connection.close()