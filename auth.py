"""scrypt password hashing, JWT sessions, persistent brute-force lockout."""
import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import jwt

import config
import database as db

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def hash_password(password: str, salt: bytes | None = None, n: int | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(config.SALT_BYTES)
    n = n or config.SCRYPT_N
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=config.SCRYPT_R, p=config.SCRYPT_P,
                        maxmem=256 * 1024 * 1024, dklen=32)
    return f"scrypt${n}${config.SCRYPT_R}${config.SCRYPT_P}${dk.hex()}", salt.hex()


def verify_password(password: str, stored: str, salt_hex: str) -> bool:
    try:
        _, n, r, p, digest = stored.split("$")
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p),
                            maxmem=256 * 1024 * 1024, dklen=32)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), digest)     # constant-time comparison


def validate_new_credentials(username: str, password: str) -> None:
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 3-32 chars: letters, digits, _ . -")
    if len(password) < 8 or len(password) > 128:
        raise ValueError("Password must be 8-128 characters")


def create_user(conn: sqlite3.Connection, username: str, password: str, role: str = "analyst") -> int:
    validate_new_credentials(username, password)
    h, salt = hash_password(password)
    cur = conn.execute("INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
                       (username, h, salt, role, db.now_str()))
    conn.commit()
    return cur.lastrowid


def create_token(username: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "role": role, "iat": now,
                       "exp": now + timedelta(hours=config.JWT_HOURS)},
                      config.get_jwt_secret(), algorithm=config.JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    return jwt.decode(token, config.get_jwt_secret(), algorithms=[config.JWT_ALGORITHM])


class LockedOut(Exception):
    def __init__(self, seconds: int):
        self.seconds = seconds


def login(conn: sqlite3.Connection, username: str, password: str) -> dict | None:
    """Returns the user row on success, None on bad credentials; raises LockedOut when locked.
    Lock state lives in the users table, so it survives restarts and is shared by all workers."""
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        # burn comparable CPU so response time does not reveal whether the user exists
        hash_password(password)
        return None
    now = datetime.now(timezone.utc)
    if row["locked_until"] and db.parse_ts(row["locked_until"]) > now:
        raise LockedOut(int((db.parse_ts(row["locked_until"]) - now).total_seconds()) + 1)
    if verify_password(password, row["password_hash"], row["salt"]):
        conn.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (row["id"],))
        conn.commit()
        return dict(row)
    attempts = (0 if row["locked_until"] else row["failed_attempts"]) + 1   # a finished lock resets the count
    if attempts >= config.LOCK_MAX_ATTEMPTS:
        until = db.now_str(now + timedelta(minutes=config.LOCK_MINUTES))
        conn.execute("UPDATE users SET failed_attempts=0, locked_until=? WHERE id=?", (until, row["id"]))
    else:
        conn.execute("UPDATE users SET failed_attempts=?, locked_until=NULL WHERE id=?", (attempts, row["id"]))
    conn.commit()
    return None


def consume_invite(conn: sqlite3.Connection, token: str) -> str | None:
    """Atomically use one invite; returns the role it grants or None if invalid/exhausted."""
    cur = conn.execute("UPDATE invite_tokens SET used_count = used_count + 1 "
                       "WHERE token=? AND is_active=1 AND used_count < max_uses", (token,))
    if cur.rowcount != 1:
        conn.rollback()
        return None
    return conn.execute("SELECT role FROM invite_tokens WHERE token=?", (token,)).fetchone()["role"]
