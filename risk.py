"""Explainable 0-100 risk score with dynamic weight renormalisation (DFD process 3.0)."""
from decimal import ROUND_HALF_UP, Decimal

CATEGORY_SEVERITY = {"C2": 1.00, "Malware": 0.90, "Phishing": 0.85,
                     "Scanning": 0.50, "Suspicious": 0.40, "Unknown": 0.20}
BASE_WEIGHTS = {"ml": 0.35, "reputation_rules": 0.25, "severity": 0.15,
                "recency": 0.10, "history": 0.10, "correlation": 0.05,
                "intel": 0.20}      # optional: only present when VirusTotal/AbuseIPDB returned data


def round_half_up(x: float, places: int = 1) -> float:
    q = Decimal(1).scaleb(-places)
    return float(Decimal(repr(round(x, 10))).quantize(q, rounding=ROUND_HALF_UP))


def compute_explainable_risk_score(
    ioc_type: str,
    category: str,
    is_in_feed: bool,
    rule_score: float,
    ml_score: float | None,
    sightings: int,
    correlation_count: int,
    recency_val: float,
    intel_score: float | None = None,
) -> tuple[float, str, str, dict]:
    """Returns (score, verdict, category, factors_json).
    The category is returned because it may be reset to 'Unknown' (unseen hashes); in the
    original report draft that assignment was local to the function and was lost."""
    spec = {
        "ml": (ml_score if ml_score is not None else 0.0,
               ml_score is not None and ioc_type in ("domain", "url")),
        "reputation_rules": (1.0 if is_in_feed else rule_score, True),
        "severity": (CATEGORY_SEVERITY.get(category, 0.20), True),
        "recency": (recency_val, True),
        "history": (min(sightings / 5.0, 1.0), True),
        "correlation": (min(correlation_count / 5.0, 1.0), True),
    }
    if intel_score is not None:          # external reputation, only when enrichment returned data
        spec["intel"] = (intel_score, True)
    active = sum(BASE_WEIGHTS[k] for k, (_, ok) in spec.items() if ok)   # never 0: 5 factors are always on
    total, factors = 0.0, {}
    for key, (val, ok) in spec.items():
        if ok:
            w = BASE_WEIGHTS[key] / active
            total += val * w
            factors[key] = {"val": round(val, 4), "base_weight": BASE_WEIGHTS[key],
                            "renormalized_weight": round(w, 4), "contribution": round(val * w * 100, 2)}
        else:
            factors[key] = {"available": False, "reason": "Not applicable for IOC type or no model loaded"}
    score = round_half_up(total * 100.0, 1)

    has_intel = intel_score is not None
    if ioc_type == "hash" and not is_in_feed and not has_intel:
        verdict, category = "Unknown", "Unknown"
    elif score >= 60.0 and (is_in_feed or (ml_score is not None and ml_score >= 0.50)
                            or (has_intel and intel_score >= 0.50)):
        verdict = "Malicious"
    elif score >= 30.0:
        verdict = "Suspicious"
    else:
        verdict = "Benign"
    return score, verdict, category, factors
