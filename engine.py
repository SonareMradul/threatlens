"""Orchestrates one analysis: parse -> rules + ML -> score -> MITRE -> persist -> alert."""
import json
import sqlite3
from datetime import datetime, timezone

import config
import database as db
import enrichment
import ml
import mitre
import webhook
from ioc import parse_ioc
from risk import compute_explainable_risk_score
from rules import evaluate_rules

ALLOWED_CATEGORIES = {"Phishing", "Malware", "C2", "Scanning", "Suspicious", "Unknown"}


def _recency(existing: sqlite3.Row | None) -> float:
    if existing is None:
        return 1.0
    age_days = (datetime.now(timezone.utc) - db.parse_ts(existing["last_seen"])).total_seconds() / 86400
    return 0.5 ** (max(age_days, 0) / config.RECENCY_HALF_LIFE_DAYS)


def _infer_category(rule_fired: dict, rule_score: float, ml_score: float | None) -> str:
    ml_hot = ml_score is not None and ml_score >= 0.5
    if "brand_impersonation" in rule_fired or (
            ml_hot and ({"phishing_keyword", "hyphen_abuse"} & rule_fired.keys())) or (
            len({"phishing_keyword", "hyphen_abuse"} & rule_fired.keys()) == 2):
        return "Phishing"
    if "high_entropy" in rule_fired and (ml_hot or rule_score >= 0.5):
        return "Suspicious"
    if ml_hot or rule_score >= 0.5:
        return "Suspicious"
    return "Unknown"


def analyze_ioc(conn: sqlite3.Connection, raw: str, *, source: str | None = None,
                source_category: str | None = None, analyst_category: str | None = None,
                enrich: bool = False) -> dict:
    p = parse_ioc(raw)
    if analyst_category and analyst_category not in ALLOWED_CATEGORIES:
        raise ValueError(f"category must be one of {sorted(ALLOWED_CATEGORIES)}")

    existing = conn.execute("SELECT * FROM iocs WHERE value = ?", (p.value,)).fetchone()
    # Feed membership: the exact indicator, or (for domains/IPs) any feed entry hosted there.
    feed_rows = conn.execute(
        "SELECT DISTINCT sources, category FROM iocs WHERE sources != '' AND (value = ? OR host = ?)",
        (p.value, p.host or p.value)).fetchall()
    feed_names = set()
    feed_category = source_category
    for r in feed_rows:
        feed_names.update(s for s in r["sources"].split("|") if s)
        feed_category = feed_category or r["category"]
    if source:
        feed_names.add(source)
    is_in_feed = bool(feed_names)

    rules_res = evaluate_rules(p.host, p.type)
    ml_score = ml.predict_malicious_probability(p.host) if p.type in ("domain", "url") and p.host else None

    if analyst_category:
        category = analyst_category
    elif is_in_feed and feed_category:
        category = feed_category
    else:
        category = _infer_category(rules_res.fired, rules_res.score, ml_score)

    intel = enrichment.lookup(p) if enrich else None         # None when disabled, unavailable or not requested
    intel_score = intel["score"] if intel else None
    if intel_score is not None and intel_score >= 0.5 and category == "Unknown":
        category = "Malware" if p.type in ("hash", "url") else "Suspicious"

    sightings = (existing["sightings"] + 1) if existing else 1
    correlation = len(feed_names)
    score, verdict, category, factors = compute_explainable_risk_score(
        p.type, category, is_in_feed, rules_res.score, ml_score, sightings, correlation, _recency(existing),
        intel_score=intel_score)
    if intel:
        factors["intel"]["sources"] = intel["sources"]
    factors["reputation_rules"]["fired"] = rules_res.fired
    factors["reputation_rules"]["feed_match"] = sorted(feed_names)
    technique = mitre.map_technique(category, p.type, verdict)

    now = db.now_str()
    sources_str = "|".join(sorted(feed_names))
    conn.execute(
        """INSERT INTO iocs (value,type,host,category,verdict,risk_score,factors_json,mitre_technique,
                             sources,sightings,first_seen,last_seen)
           VALUES (?,?,?,?,?,?,?,?,?,1,?,?)
           ON CONFLICT(value) DO UPDATE SET category=excluded.category, verdict=excluded.verdict,
             risk_score=excluded.risk_score, factors_json=excluded.factors_json,
             mitre_technique=excluded.mitre_technique, sources=excluded.sources,
             sightings=iocs.sightings+1, last_seen=excluded.last_seen""",
        (p.value, p.type, p.host, category, verdict, score, json.dumps(factors), technique,
         sources_str, now, now))
    ioc_id = conn.execute("SELECT id FROM iocs WHERE value = ?", (p.value,)).fetchone()["id"]

    alert_id = None
    new_alert = None
    if score >= config.ALERT_THRESHOLD:
        sev = "Critical" if score >= config.CRITICAL_THRESHOLD else "High"
        open_alert = conn.execute(
            "SELECT id FROM alerts WHERE ioc_id = ? AND status != 'Resolved'", (ioc_id,)).fetchone()
        if open_alert:       # one live alert per indicator: refresh instead of duplicating
            alert_id = open_alert["id"]
            conn.execute("UPDATE alerts SET risk_score=?, severity=?, updated_at=? WHERE id=?",
                         (score, sev, now, alert_id))
        else:
            alert_id = conn.execute(
                "INSERT INTO alerts (ioc_id, ioc_value, risk_score, severity, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?)", (ioc_id, p.value, score, sev, now, now)).lastrowid
            new_alert = {"id": alert_id, "ioc": p.value, "type": p.type, "risk_score": score, "severity": sev,
                         "category": category, "verdict": verdict, "mitre": technique, "created_at": now}
    conn.commit()
    if new_alert:
        webhook.notify_alert(new_alert)       # after commit; background delivery, never raises

    return {"id": ioc_id, "value": p.value, "type": p.type, "host": p.host, "category": category,
            "verdict": verdict, "risk_score": score, "factors": factors, "sightings": sightings,
            "mitre": mitre.describe(technique), "alert_id": alert_id, "in_feed": is_in_feed, "intel": intel, "intel_enabled": enrichment.enabled(),
            "ml_available": factors["ml"].get("available", True)}
