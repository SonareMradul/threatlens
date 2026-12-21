"""Lexical feature extraction (8 features) and Random Forest inference."""
import ipaddress
import os
from typing import Any, Dict

import config
from rules import PHISHING_KEYWORDS, shannon_entropy

FEATURE_NAMES = ["length", "digit_ratio", "hyphen_count", "dot_count", "entropy",
                 "suspicious_keyword_count", "tld_length", "ip_literal_flag"]


def extract_hostname_features(hostname: str) -> Dict[str, Any]:
    h = hostname.strip().lower()
    length = len(h)
    parts = h.split(".")
    try:
        ipaddress.IPv4Address(h)
        ip_flag = 1
    except ValueError:
        ip_flag = 0
    return {
        "length": length,
        "digit_ratio": round(sum(c.isdigit() for c in h) / max(length, 1), 4),
        "hyphen_count": h.count("-"),
        "dot_count": h.count("."),
        "entropy": shannon_entropy(h),
        "suspicious_keyword_count": sum(1 for kw in PHISHING_KEYWORDS if kw in h),
        "tld_length": len(parts[-1]) if len(parts) > 1 else 0,
        "ip_literal_flag": ip_flag,
    }


def feature_vector(hostname: str) -> list:
    f = extract_hostname_features(hostname)
    return [f[n] for n in FEATURE_NAMES]


_model = None
_model_mtime = None


def load_model():
    """Load model.joblib lazily; returns None if it has not been trained yet.
    Only load model files you trained yourself - joblib files are pickles."""
    global _model, _model_mtime
    path = config.MODEL_PATH
    if not os.path.exists(path):
        _model = None
        return None
    mtime = os.path.getmtime(path)
    if _model is None or mtime != _model_mtime:
        import joblib
        _model = joblib.load(path)
        _model.n_jobs = 1          # single-row inference is faster without a thread pool
        _model_mtime = mtime
    return _model


def predict_malicious_probability(hostname: str) -> float | None:
    """P(malicious) in [0,1], or None when no model is available (ML factor is then
    switched off and the remaining weights are renormalised)."""
    model = load_model()
    if model is None:
        return None
    proba = model.predict_proba([feature_vector(hostname)])[0]
    idx = list(model.classes_).index(1)
    return float(proba[idx])
