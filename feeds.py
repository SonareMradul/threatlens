"""Fault-tolerant threat-feed synchronisation (abuse.ch URLhaus + Feodo Tracker)."""
import csv
import io
import json
import time

import requests

import config
import database as db
from engine import analyze_ioc
from ioc import parse_ioc

MAX_PER_FEED = 300
FALLBACK_STATUSES = {401, 403, 410}      # auth required / forbidden / endpoint removed
RETRY_STATUSES = {429, 500, 502, 503, 504}


def _fetch(url: str) -> str:
    headers = {"User-Agent": "ThreatLens/1.0 (academic project)"}
    if config.ABUSE_CH_AUTH_KEY:
        headers["Auth-Key"] = config.ABUSE_CH_AUTH_KEY
    last = None
    for attempt in range(3):
        try:
            r = requests.get(url, headers=headers, timeout=15)
        except (requests.Timeout, requests.ConnectionError) as e:
            last = e
            time.sleep(min(2 ** attempt, 4))
            continue
        if r.status_code in RETRY_STATUSES:                         # rate limit / transient server error
            wait = r.headers.get("Retry-After", "")
            time.sleep(min(int(wait) if wait.isdigit() else 2 ** attempt, 5))
            last = RuntimeError(f"HTTP {r.status_code}")
            continue
        r.raise_for_status()                                         # 401/403/410 -> HTTPError -> fallback
        r.encoding = "utf-8"
        return r.text
    raise RuntimeError(f"feed unavailable after retries: {last}")


def _data_lines(text: str):
    return (ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))


def parse_urlhaus(text: str) -> list[str]:
    out = []
    for row in csv.reader(_data_lines(text)):
        if len(row) >= 4 and row[3].strip().lower() == "online":
            out.append(row[2].strip())
    return out


def parse_feodo(text: str) -> list[str]:
    out = []
    for row in csv.reader(_data_lines(text)):
        if len(row) >= 2 and row[0].lower() != "first_seen_utc":
            out.append(row[1].strip())
    return out


PARSERS = {"urlhaus": parse_urlhaus, "feodo": parse_feodo}


def sync_feed(conn, name: str, actor: str = "system") -> dict:
    cfg = config.FEEDS[name]
    mode = "live"
    try:
        indicators = PARSERS[cfg["fallback_key"]](_fetch(cfg["url"]))
        if not indicators:
            raise ValueError("feed parsed but contained no usable indicators")
    except Exception as e:                                           # network, HTTP, schema - all degrade gracefully
        mode = "fallback"
        db.audit(conn, actor, "FEED_FALLBACK", f"{name}: {type(e).__name__}: {e}")
        with open(config.DATA_DIR / "fallback_feeds.json", encoding="utf-8") as f:
            indicators = json.load(f)[cfg["fallback_key"]]

    accepted = rejected = 0
    for raw in indicators[:MAX_PER_FEED]:
        try:
            parse_ioc(raw)
        except ValueError:
            rejected += 1
            continue
        analyze_ioc(conn, raw, source=name, source_category=cfg["category"])
        accepted += 1
    status = "Active" if mode == "live" else "Fallback (offline dataset)"
    conn.execute("UPDATE threat_sources SET last_sync=?, ioc_count=?, status=? WHERE name=?",
                 (db.now_str(), accepted, status, name))
    conn.commit()
    return {"feed": name, "mode": mode, "accepted": accepted, "rejected": rejected}


def sync_all(conn, actor: str = "system") -> list[dict]:
    results = [sync_feed(conn, n, actor) for n in config.FEEDS]
    db.audit(conn, actor, "FEED_SYNC", json.dumps(results))
    return results
