"""CSV and STIX 2.1 exporters for IOCs and alerts."""
import csv
import io
import uuid
from datetime import datetime

from ioc import parse_ioc

NAMESPACE = uuid.UUID("6f1c2b7e-3d1a-4c55-9a0e-2f7a5d3b9c11")   # fixed, so the same IOC always gets the same STIX id
IOC_COLUMNS = ["value", "type", "category", "verdict", "risk_score", "mitre_technique", "sources",
               "sightings", "first_seen", "last_seen"]
ALERT_COLUMNS = ["id", "ioc_value", "severity", "status", "risk_score", "verdict", "category",
                 "mitre_technique", "notes", "created_at", "updated_at"]
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
INDICATOR_TYPES = {"Malicious": ["malicious-activity"], "Suspicious": ["anomalous-activity"],
                   "Benign": ["benign"], "Unknown": ["unknown"]}


def csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection (cells starting with = + - @ tab or CR)."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _to_csv(rows, columns) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(columns)
    for r in rows:
        w.writerow([csv_safe(r[c]) for c in columns])
    return buf.getvalue()


def iocs_to_csv(rows) -> str:
    return _to_csv(rows, IOC_COLUMNS)


def alerts_to_csv(rows) -> str:
    return _to_csv(rows, ALERT_COLUMNS)


def _ts(s: str) -> str:
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _lit(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "\\'")


def stix_pattern(ioc_type: str, value: str) -> str:
    if ioc_type == "domain":
        return f"[domain-name:value = '{_lit(value)}']"
    if ioc_type == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = '{_lit(value)}']"
    if ioc_type == "url":
        return f"[url:value = '{_lit('http://' + value)}']"      # the scheme is normalised away at ingestion
    name = HASH_NAMES[parse_ioc(value).subtype]
    return f"[file:hashes.'{name}' = '{_lit(value)}']"


def iocs_to_stix(rows) -> dict:
    objects = []
    for r in rows:
        obj = {
            "type": "indicator", "spec_version": "2.1",
            "id": "indicator--" + str(uuid.uuid5(NAMESPACE, r["value"])),
            "created": _ts(r["first_seen"]), "modified": _ts(r["last_seen"]),
            "name": r["value"],
            "description": f"ThreatLens verdict {r['verdict']}, risk score {r['risk_score']}, category {r['category']}.",
            "indicator_types": INDICATOR_TYPES.get(r["verdict"], ["unknown"]),
            "pattern": stix_pattern(r["type"], r["value"]), "pattern_type": "stix",
            "valid_from": _ts(r["first_seen"]),
            "confidence": max(0, min(100, int(round(r["risk_score"])))),
            "labels": [r["category"].lower()],
        }
        if r["mitre_technique"]:
            tid = r["mitre_technique"]
            obj["external_references"] = [{"source_name": "mitre-attack", "external_id": tid,
                                           "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}]
        objects.append(obj)
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objects}
