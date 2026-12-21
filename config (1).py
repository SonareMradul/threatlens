"""Central configuration. Everything can be overridden with environment variables."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = os.environ.get("THREATLENS_DB", str(BASE_DIR / "threatlens.db"))
MODEL_PATH = os.environ.get("THREATLENS_MODEL", str(BASE_DIR / "model.joblib"))
METRICS_PATH = BASE_DIR / "metrics.json"

ALERT_THRESHOLD = 60.0          # risk score at/above which an alert is opened
CRITICAL_THRESHOLD = 80.0       # alert severity "Critical" at/above this, otherwise "High"
RECENCY_HALF_LIFE_DAYS = 14.0   # recency = 0.5 ** (days_since_last_seen / half_life)

JWT_ALGORITHM = "HS256"
JWT_HOURS = 8
LOCK_MAX_ATTEMPTS = 5
LOCK_MINUTES = 5

# scrypt cost. N must be a power of two. Raise N on stronger hardware.
SCRYPT_N = int(os.environ.get("THREATLENS_SCRYPT_N", 2 ** 14))
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16

# Optional abuse.ch Auth-Key (abuse.ch now requires one for most feeds)
ABUSE_CH_AUTH_KEY = os.environ.get("ABUSE_CH_AUTH_KEY", "")

FEEDS = {
    "abuse.ch URLhaus": {
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "category": "Malware",
        "fallback_key": "urlhaus",
    },
    "abuse.ch Feodo Tracker": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "category": "C2",
        "fallback_key": "feodo",
    },
}


def get_jwt_secret() -> str:
    """JWT signing key: env var, else a random key persisted next to the DB (mode 600)."""
    env = os.environ.get("THREATLENS_JWT_SECRET")
    if env:
        return env
    path = BASE_DIR / ".jwt_secret"
    if path.exists():
        return path.read_text().strip()
    key = secrets.token_hex(32)
    path.write_text(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key
