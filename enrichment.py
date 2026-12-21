"""Optional threat-intel enrichment (VirusTotal v3, AbuseIPDB v2).

Disabled unless VT_API_KEY and/or ABUSEIPDB_API_KEY are set. Never raises: any network, quota or
parsing problem simply returns None and the analysis continues without the extra factor.
Results are cached in memory so repeated lookups do not burn API quota.
"""
import base64
import threading
import time

import requests

import config
from ioc import ParsedIOC, refang

_cache: dict[str, tuple[float, dict | None]] = {}
_lock = threading.Lock()


def enabled() -> bool:
    return bool(config.VT_API_KEY or config.ABUSEIPDB_API_KEY)


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def _vt(p: ParsedIOC) -> dict | None:
    if not config.VT_API_KEY:
        return None
    if p.type == "ip":
        path = f"ip_addresses/{p.value}"
    elif p.type == "domain":
        path = f"domains/{p.value}"
    elif p.type == "hash":
        path = f"files/{p.value}"
    else:
        url = refang(p.raw).strip()
        if "://" not in url:
            url = "http://" + url
        path = "urls/" + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    r = requests.get("https://www.virustotal.com/api/v3/" + path, headers={"x-apikey": config.VT_API_KEY},
                     timeout=config.ENRICH_TIMEOUT)
    if r.status_code != 200:                      # 404 = unknown to VT, 401/429 = key or quota problem
        return None
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    m, s = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    return {"score": min(1.0, (m + 0.5 * s) / 5.0),
            "detail": {"malicious": m, "suspicious": s, "harmless": int(stats.get("harmless", 0)),
                       "undetected": int(stats.get("undetected", 0))}}


def _abuseipdb(p: ParsedIOC) -> dict | None:
    if p.type != "ip" or not config.ABUSEIPDB_API_KEY:
        return None
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     params={"ipAddress": p.value, "maxAgeInDays": 90},
                     headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                     timeout=config.ENRICH_TIMEOUT)
    if r.status_code != 200:
        return None
    d = r.json()["data"]
    return {"score": min(1.0, max(0.0, float(d["abuseConfidenceScore"]) / 100.0)),
            "detail": {"abuse_confidence": int(d["abuseConfidenceScore"]), "total_reports": int(d.get("totalReports", 0))}}


def lookup(p: ParsedIOC) -> dict | None:
    """Returns {"score": 0..1, "sources": {name: detail}} or None when nothing could be fetched."""
    if not enabled():
        return None
    now = time.time()
    with _lock:
        hit = _cache.get(p.value)
        if hit and now - hit[0] < config.ENRICH_CACHE_SECONDS:
            return hit[1]
    sources, scores = {}, []
    for name, fn in (("virustotal", _vt), ("abuseipdb", _abuseipdb)):
        try:
            res = fn(p)
        except (requests.RequestException, ValueError, KeyError, TypeError):
            res = None
        if res:
            sources[name] = res["detail"]
            scores.append(res["score"])
    out = {"score": round(max(scores), 4), "sources": sources} if scores else None
    with _lock:
        _cache[p.value] = (now, out)
    return out
