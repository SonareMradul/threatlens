"""Outbound alert webhook (SOAR-style). Enabled by THREATLENS_WEBHOOK_URL.

A JSON POST is sent when a NEW alert is opened at or above THREATLENS_WEBHOOK_MIN_SEVERITY
(default Critical). If THREATLENS_WEBHOOK_SECRET is set the body is signed:
    X-ThreatLens-Signature: sha256=<hex HMAC-SHA256 of the raw body>
Delivery runs on a small background pool, never blocks analysis and never raises.
"""
import hashlib
import hmac
import json
from concurrent.futures import ThreadPoolExecutor

import requests

import config

SEVERITY_RANK = {"High": 1, "Critical": 2}
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="tl-webhook")


def _deliver(url: str, alert: dict) -> None:
    body = json.dumps({"event": "alert.created", "alert": alert}, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "ThreatLens/1.0"}
    if config.WEBHOOK_SECRET:
        headers["X-ThreatLens-Signature"] = "sha256=" + hmac.new(config.WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    try:
        requests.post(url, data=body, headers=headers, timeout=5)
    except requests.RequestException:
        pass


def notify_alert(alert: dict) -> bool:
    """Queue a delivery; returns True if one was queued."""
    url = config.WEBHOOK_URL
    if not url:
        return False
    if SEVERITY_RANK.get(alert.get("severity"), 0) < SEVERITY_RANK.get(config.WEBHOOK_MIN_SEVERITY, 2):
        return False
    _pool.submit(_deliver, url, alert)
    return True
