"""Train the 300-tree Random Forest on 8 lexical hostname features.

    python train.py                      # bundled seed + synthetic data (demo quality)
    python train.py --csv labelled.csv   # your own data: columns  domain,label  (label 1 = malicious)

IMPORTANT: the bundled dataset is synthetic. Metrics measured on it show the pipeline works but
do NOT predict real-world accuracy. For real results train on e.g. Tranco top-sites (benign) and
PhishTank/URLhaus hostnames (malicious).
"""
import argparse
import csv
import json
import random

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import cross_val_score, train_test_split

import config
from ml import FEATURE_NAMES, feature_vector

BENIGN_SEED = """google.com youtube.com facebook.com wikipedia.org amazon.com twitter.com instagram.com linkedin.com
netflix.com microsoft.com apple.com github.com stackoverflow.com reddit.com yahoo.com bing.com whatsapp.com
zoom.us dropbox.com paypal.com ebay.com adobe.com salesforce.com oracle.com ibm.com intel.com nvidia.com
cloudflare.com mozilla.org python.org nodejs.org kernel.org debian.org ubuntu.com redhat.com docker.com
medium.com quora.com bbc.co.uk theguardian.com nytimes.com cnn.com bloomberg.com reuters.com
flipkart.com paytm.com irctc.co.in sbi.co.in hdfcbank.com icicibank.com lpu.in lpu.co.in nptel.ac.in iitb.ac.in
mit.edu stanford.edu harvard.edu ox.ac.uk cam.ac.uk coursera.org udemy.com khanacademy.org edx.org
spotify.com twitch.tv discord.com slack.com notion.so figma.com canva.com atlassian.com trello.com
t-mobile.com e-bay.com coca-cola.com rolls-royce.com mercedes-benz.com saint-gobain.com credit-suisse.com
login.microsoftonline.com accounts.google.com support.apple.com support.microsoft.com secure.bankofamerica.com
signin.aws.amazon.com myaccount.google.com id.atlassian.com auth0.com account.microsoft.com service.nhs.uk
mail.google.com docs.google.com drive.google.com maps.google.com en.wikipedia.org www.bbc.co.uk
cdn.jsdelivr.net fonts.googleapis.com api.github.com raw.githubusercontent.com pypi.org npmjs.com crates.io
wordpress.com blogspot.com tumblr.com pinterest.com snapchat.com tiktok.com telegram.org signal.org
booking.com airbnb.com expedia.com tripadvisor.com uber.com lyft.com swiggy.com zomato.com ola.com
walmart.com target.com bestbuy.com costco.com ikea.com nike.com adidas.com zara.com hm.com uniqlo.com
nasa.gov nih.gov who.int un.org europa.eu gov.uk usa.gov india.gov.in""".split()
WORDS = """blue red green north south east west happy quick bright smart local global daily family travel coffee garden
studio market design cloud data tech health books music photo sports news city green solar urban river mountain
digital kitchen fashion fitness events academy bakery clinic dental legal travel realty finance craft pixel orbit""".split()
BRANDS = ["paypal", "google", "facebook", "amazon", "apple", "microsoft", "icloud", "netflix", "instagram",
          "whatsapp", "linkedin", "dropbox", "outlook", "paytm", "hdfcbank", "binance", "coinbase", "steam"]
KEYWORDS = ["login", "verify", "account", "update", "secure", "banking", "signin", "confirm", "wallet",
            "support", "service", "credential"]
TLDS_COMMON = ["com", "net", "org", "io", "in", "co", "info", "online", "site"]
TLDS_ABUSED = ["xyz", "top", "tk", "click", "work", "icu", "cam", "loan", "gq", "ml"]
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def synth_benign(rng, n):
    out = []
    for _ in range(n):
        base = rng.choice(WORDS) + rng.choice(["", "", "-"]) + rng.choice(WORDS)
        if rng.random() < 0.3:
            base = syllable_name(rng)                   # made-up but pronounceable brand names
        host = base + "." + rng.choice(TLDS_COMMON + ["com"] * 4)
        if rng.random() < 0.25:
            host = rng.choice(["www", "mail", "blog", "shop", "app", "docs"]) + "." + host
        if rng.random() < 0.05:                       # legit but "suspicious-looking": keyword / extra hyphen
            host = rng.choice(["support", "secure", "login", "account"]) + "." + host
        out.append(host)
    return out


def syllable_name(rng):
    cons, vow = "bcdfghklmnprstvz", "aeiou"
    return "".join(rng.choice(cons) + rng.choice(vow) for _ in range(rng.randint(2, 4))) + rng.choice(["", "", "n", "r", "x"])


def typo(rng, s):
    i = rng.randrange(1, len(s) - 1)
    op = rng.choice(["swap", "drop", "dup", "leet"])
    if op == "swap":
        return s[:i] + s[i + 1] + s[i] + s[i + 2:]
    if op == "drop":
        return s[:i] + s[i + 1:]
    if op == "dup":
        return s[:i] + s[i] + s[i:]
    return s.replace("o", "0", 1).replace("i", "1", 1).replace("l", "1", 1)


def synth_malicious(rng, n):
    out = []
    for _ in range(n):
        kind = rng.choices(["phish", "typo", "dga", "nested", "ipbased", "short"], [30, 20, 25, 8, 5, 12])[0]
        tld = rng.choice(TLDS_ABUSED + TLDS_COMMON)
        if kind == "phish":
            toks = [rng.choice(BRANDS)] + rng.sample(KEYWORDS, rng.randint(1, 3))
            rng.shuffle(toks)
            sep = rng.choice(["-", "-", ""])
            host = sep.join(toks) + "." + tld
            if rng.random() < 0.3:
                host = "www." + host
        elif kind == "typo":
            host = typo(rng, rng.choice(BRANDS)) + rng.choice(["", "-" + rng.choice(KEYWORDS)]) + "." + tld
        elif kind == "dga":
            host = "".join(rng.choice(LETTERS + "0123456789") for _ in range(rng.randint(9, 24))) + "." + tld
        elif kind == "nested":
            parts = ["".join(rng.choice(LETTERS + "0123456789") for _ in range(rng.randint(3, 8))) for _ in range(rng.randint(3, 5))]
            host = ".".join(parts) + "." + tld
        elif kind == "ipbased":
            host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        else:
            host = "".join(rng.choice(LETTERS + "0123456789") for _ in range(rng.randint(5, 9))) + "." + rng.choice(TLDS_ABUSED)
        out.append(host)
    return out


def build_dataset(seed=42):
    rng = random.Random(seed)
    benign = list(dict.fromkeys(BENIGN_SEED + synth_benign(rng, 1700)))
    mal = list(dict.fromkeys(synth_malicious(rng, 1300)))
    rows = [(h, 0) for h in benign] + [(h, 1) for h in mal]
    rng.shuffle(rows)
    return rows


def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return [(r["domain"].strip().lower(), int(r["label"])) for r in csv.DictReader(f)]


def train_threatlens_rf_model(rows, save_path=None):
    X = np.array([feature_vector(h) for h, _ in rows], dtype=float)
    y = np.array([l for _, l in rows])
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1)
    rf.fit(X_tr, y_tr)
    pred, proba = rf.predict(X_te), rf.predict_proba(X_te)[:, 1]
    cv = cross_val_score(RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1),
                         X, y, cv=5, scoring="f1")
    metrics = {
        "samples": int(len(y)), "malicious": int(y.sum()), "benign": int((y == 0).sum()),
        "train": int(len(y_tr)), "test": int(len(y_te)),
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_te, pred), 4),
        "recall": round(recall_score(y_te, pred), 4),
        "f1": round(f1_score(y_te, pred), 4),
        "roc_auc": round(roc_auc_score(y_te, proba), 4),
        "cv_f1_mean": round(float(cv.mean()), 4), "cv_f1_std": round(float(cv.std()), 4),
        "confusion_matrix": confusion_matrix(y_te, pred).tolist(),
        "feature_importance": {n: round(float(v) * 100, 1) for n, v in
                               sorted(zip(FEATURE_NAMES, rf.feature_importances_), key=lambda t: -t[1])},
    }
    print(classification_report(y_te, pred, target_names=["benign", "malicious"]))
    joblib.dump(rf, save_path or config.MODEL_PATH)
    config.METRICS_PATH.write_text(json.dumps(metrics, indent=2))
    return rf, metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="labelled CSV with columns domain,label")
    args = ap.parse_args()
    data = load_csv(args.csv) if args.csv else build_dataset()
    _, m = train_threatlens_rf_model(data)
    print(json.dumps(m, indent=2))
