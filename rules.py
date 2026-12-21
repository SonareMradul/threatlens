"""Static heuristic rule engine: six lexical rules (explicitly listed here) + feed matching."""
import math
from dataclasses import dataclass, field

PHISHING_KEYWORDS = {
    "login", "verify", "account", "update", "secure", "banking", "signin",
    "confirm", "wallet", "support", "service", "credential",
}
BRANDS = [
    "paypal", "google", "facebook", "amazon", "apple", "microsoft", "icloud", "netflix",
    "instagram", "whatsapp", "linkedin", "twitter", "dropbox", "outlook", "github", "yahoo",
    "ebay", "paytm", "hdfcbank", "icicibank", "sbi", "binance", "coinbase", "steam",
]
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "gq", "cf", "ml", "ga", "click",
                   "country", "work", "loan", "rest", "cam", "icu", "monster"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}

# weight of each rule; rule_score = min(1.0, sum of weights of the rules that fired)
RULE_WEIGHTS = {
    "hyphen_abuse": 0.25,
    "phishing_keyword": 0.25,
    "high_entropy": 0.30,
    "suspicious_tld": 0.20,
    "brand_impersonation": 0.45,
    "structural_anomaly": 0.20,
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return round(-sum((text.count(c) / n) * math.log2(text.count(c) / n) for c in set(text)), 4)


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable_label(host: str) -> str:
    parts = host.split(".")
    if len(parts) < 2:
        return host
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return parts[-3]
    return parts[-2]


def _brand_hit(label: str) -> str | None:
    tokens = [t for t in label.split("-") if t]
    leet = str.maketrans("013$@5", "oleaas")
    for brand in BRANDS:
        for tok in tokens:
            if tok == brand:
                if len(tokens) > 1:
                    return f"brand '{brand}' embedded in a longer hyphenated name"
                continue
            t2 = tok.translate(leet) if any(ch.isdigit() for ch in tok) else tok
            d = edit_distance(t2, brand)
            if len(tok) >= 5 and (d == 1 or (len(brand) >= 8 and d == 2)):
                return f"'{tok}' is {d} edit(s) from brand '{brand}'"
    return None


@dataclass
class RuleResult:
    score: float = 0.0
    fired: dict = field(default_factory=dict)   # rule name -> human-readable reason


def evaluate_rules(host: str | None, ioc_type: str) -> RuleResult:
    """Rules apply to domains and URLs (and IP-literal URLs); raw IPs/hashes get no lexical rules."""
    res = RuleResult()
    if not host or ioc_type in ("hash", "ip"):
        return res
    label = registrable_label(host)
    tld = host.rsplit(".", 1)[-1]
    is_ip_host = host.replace(".", "").isdigit()

    if label.count("-") >= 2:
        res.fired["hyphen_abuse"] = f"{label.count('-')} hyphens in '{label}'"
    kws = sorted(k for k in PHISHING_KEYWORDS if k in host)
    if kws:
        res.fired["phishing_keyword"] = "keywords: " + ", ".join(kws)
    ent = shannon_entropy(label)
    if len(label) >= 10 and ent > 3.5:
        res.fired["high_entropy"] = f"entropy {ent} on {len(label)}-char label (DGA-like)"
    if tld in SUSPICIOUS_TLDS:
        res.fired["suspicious_tld"] = f".{tld} is a frequently abused TLD"
    hit = None if is_ip_host else _brand_hit(label)
    if hit:
        res.fired["brand_impersonation"] = hit
    digits = sum(c.isdigit() for c in host) / max(len(host), 1)
    reasons = []
    if is_ip_host:
        reasons.append("IP literal used as hostname")
    if len(host) > 40:
        reasons.append("hostname longer than 40 chars")
    if host.count(".") >= 4:
        reasons.append("deep subdomain nesting")
    if digits > 0.3 and not is_ip_host:
        reasons.append("digit ratio above 0.30")
    if "xn--" in host:
        reasons.append("punycode label")
    if reasons:
        res.fired["structural_anomaly"] = "; ".join(reasons)

    res.score = round(min(1.0, sum(RULE_WEIGHTS[r] for r in res.fired)), 4)
    return res
