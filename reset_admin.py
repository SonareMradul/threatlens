import auth, database as db

conn = db.get_conn()
h, salt = auth.hash_password("NewPass1234")
conn.execute(
    "UPDATE users SET password_hash=?, salt=?, failed_attempts=0, locked_until=NULL WHERE username='admin'",
    (h, salt),
)
conn.commit()
print("rows updated:", conn.total_changes)