"""Populate a demo database (no web server needed):  python seed_demo.py"""
import json
import database as db, engine, feeds
from unittest import mock

DEMO = ["paypal-update-center.com", "facevook.com", "exampl3.com", "br-icloud.com.br", "google.com",
        "wikipedia.org", "secure-login-verify-account-x7k2q9zpw.xyz", "xjkqpzlwmvbd.top",
        "d41d8cd98f00b204e9800998ecf8427e", "accounts.google.com", "github.com", "192.0.2.77"]

if __name__ == "__main__":
    db.init_db()
    conn = db.get_conn()
    print(json.dumps(feeds.sync_all(conn, "seed"), indent=1))     # offline fallback if feeds are unreachable
    for d in DEMO:
        r = engine.analyze_ioc(conn, d)
        print(f"{r['value']:<45}{r['type']:<7}{r['category']:<11}{r['verdict']:<10}{r['risk_score']:>6}  {r['mitre']['id'] if r['mitre'] else 'N/A'}")
