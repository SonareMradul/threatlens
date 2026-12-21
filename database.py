"""SQLite persistence: 6 tables + indexes. All queries are parameterised."""
import sqlite3
from datetime import datetime, timezone

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin','analyst','viewer')),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS invite_tokens (
    token TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin','analyst','viewer')),
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS threat_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    category TEXT NOT NULL,
    last_sync TIMESTAMP,
    ioc_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Pending'
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    value TEXT UNIQUE NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('domain','url','ip','hash')),
    host TEXT,
    category TEXT NOT NULL CHECK (category IN ('Phishing','Malware','C2','Scanning','Suspicious','Unknown')),
    verdict TEXT NOT NULL CHECK (verdict IN ('Malicious','Suspicious','Benign','Unknown')),
    risk_score REAL NOT NULL,
    factors_json TEXT NOT NULL,
    mitre_technique TEXT,
    sources TEXT NOT NULL DEFAULT '',
    sightings INTEGER NOT NULL DEFAULT 1,
    first_seen TIMESTAMP NOT NULL,
    last_seen TIMESTAMP NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_id INTEGER NOT NULL,
    ioc_value TEXT NOT NULL,
    risk_score REAL NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('High','Critical')),
    status TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','Investigating','Resolved')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    FOREIGN KEY (ioc_id) REFERENCES iocs(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    timestamp TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iocs_host ON iocs(host);
CREATE INDEX IF NOT EXISTS idx_iocs_verdict_score ON iocs(verdict, risk_score);
CREATE INDEX IF NOT EXISTS idx_alerts_status_score ON alerts(status, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ioc ON alerts(ioc_id);
CREATE INDEX IF NOT EXISTS idx_audit_username_time ON audit_log(username, timestamp DESC);
"""
# NOTE: iocs.value is UNIQUE, so SQLite already maintains an index on it; a second
# index (idx_iocs_value in the earlier report draft) would be redundant.


def now_str(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S")


def parse_ts(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def get_conn(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or config.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(path: str | None = None) -> None:
    conn = get_conn(path)
    try:
        conn.executescript(SCHEMA)
        for name, feed in config.FEEDS.items():
            conn.execute(
                "INSERT OR IGNORE INTO threat_sources (name, url, category) VALUES (?,?,?)",
                (name, feed["url"], feed["category"]),
            )
        conn.commit()
    finally:
        conn.close()


def audit(conn: sqlite3.Connection, username: str, action: str, details: str, ip: str = "-") -> None:
    conn.execute(
        "INSERT INTO audit_log (username, action, details, ip_address, timestamp) VALUES (?,?,?,?,?)",
        (username, action, details[:500], ip, now_str()),
    )
    conn.commit()
