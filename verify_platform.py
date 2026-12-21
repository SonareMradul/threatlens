"""ThreatLens test-suite.   python verify_platform.py      (or: python -m unittest -v verify_platform)
API tests need fastapi + httpx; they are skipped (and reported as skipped) when those are missing."""
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_tmp = tempfile.mkdtemp(prefix="tl_test_")
os.environ["THREATLENS_DB"] = os.path.join(_tmp, "test.db")
os.environ["THREATLENS_MODEL"] = os.path.join(_tmp, "model.joblib")
os.environ["THREATLENS_JWT_SECRET"] = "test-secret-" + "x" * 32
os.environ["THREATLENS_SCRYPT_N"] = str(2 ** 12)       # fast hashing for tests only

import auth, config, database as db, engine, enrichment, exporter, feeds, ml, ratelimit, risk, webhook                     # noqa: E402
from ioc import parse_ioc                                                         # noqa: E402
from rules import evaluate_rules, shannon_entropy                                 # noqa: E402
import train                                                                      # noqa: E402

train.train_threatlens_rf_model(train.build_dataset(), os.environ["THREATLENS_MODEL"])
config.METRICS_PATH.unlink(missing_ok=True)   # keep the repo's real metrics.json untouched by test runs


def fresh_conn():
    path = os.path.join(_tmp, f"t{time.time_ns()}.db")
    db.init_db(path)
    return db.get_conn(path)


class TestIOCDetector(unittest.TestCase):
    CASES = [("192.0.2.45", "ip"), ("2001:db8::1", "ip"), ("Example.COM", "domain"),
             ("http://evil.example.com/a.exe", "url"), ("hxxps://bad[.]site[.]xyz/x", "url"),
             ("d41d8cd98f00b204e9800998ecf8427e", "hash"), ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "hash"),
             ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hash"),
             ("evil.example.com/path", "url")]

    def test_types(self):
        for raw, typ in self.CASES:
            with self.subTest(raw=raw):
                self.assertEqual(parse_ioc(raw).type, typ)

    def test_hash_subtypes_and_normalisation(self):
        self.assertEqual(parse_ioc("D41D8CD98F00B204E9800998ECF8427E").subtype, "md5")
        self.assertEqual(parse_ioc("HTTP://Evil.Example.com/A").value, "evil.example.com/a")
        self.assertEqual(parse_ioc("http://x.example.com/p").value, parse_ioc("https://x.example.com/p").value)

    def test_rejects_garbage(self):
        for bad in ["", "   ", "not a domain", "localhost", "a" * 3000, "javascript:alert(1)", "<script>alert(1)</script>"]:
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    parse_ioc(bad)


class TestFeatureExtractor(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertEqual(shannon_entropy("ab"), 1.0)
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_eight_features(self):
        f = ml.extract_hostname_features("Paypal-Update-Center.com")
        self.assertEqual(list(f), ml.FEATURE_NAMES)
        self.assertEqual(len(f), 8)
        self.assertEqual((f["length"], f["hyphen_count"], f["dot_count"], f["tld_length"]), (24, 2, 1, 3))
        self.assertEqual(f["suspicious_keyword_count"], 1)          # "update"
        self.assertEqual(f["ip_literal_flag"], 0)
        self.assertEqual(ml.extract_hostname_features("192.0.2.1")["ip_literal_flag"], 1)
        self.assertAlmostEqual(ml.extract_hostname_features("a1b2.com")["digit_ratio"], 0.25)


class TestRuleEngine(unittest.TestCase):
    def test_saturates_at_one(self):
        r = evaluate_rules("secure-login-verify-account-x7k2q9zpw.xyz", "domain")
        self.assertEqual(r.score, 1.0)
        self.assertGreaterEqual(len(r.fired), 4)

    def test_brand_typosquat_and_clean(self):
        self.assertIn("brand_impersonation", evaluate_rules("facevook.com", "domain").fired)
        self.assertIn("brand_impersonation", evaluate_rules("br-icloud.com.br", "domain").fired)
        self.assertEqual(evaluate_rules("google.com", "domain").score, 0.0)
        self.assertEqual(evaluate_rules("wikipedia.org", "domain").score, 0.0)

    def test_ip_and_hash_have_no_lexical_rules(self):
        self.assertEqual(evaluate_rules("192.0.2.1", "ip").score, 0.0)
        self.assertEqual(evaluate_rules(None, "hash").score, 0.0)


class TestRenormalisation(unittest.TestCase):
    def test_report_scenario_a(self):
        s, v, c, f = risk.compute_explainable_risk_score("domain", "Phishing", False, 0.80, 0.90, 1, 0, 1.0)
        self.assertEqual(s, 76.3)
        self.assertAlmostEqual(sum(x["renormalized_weight"] for x in f.values()), 1.0, places=3)

    def test_report_scenario_b_ip(self):
        s, v, c, f = risk.compute_explainable_risk_score("ip", "C2", True, 0.0, None, 2, 1, 1.0)
        self.assertEqual(s, 84.6)
        self.assertFalse(f["ml"]["available"])
        self.assertAlmostEqual(f["reputation_rules"]["renormalized_weight"], 0.3846, places=4)
        self.assertAlmostEqual(sum(x.get("renormalized_weight", 0) for x in f.values()), 1.0, places=3)
        self.assertEqual(v, "Malicious")

    def test_weights_sum_to_one_for_every_type(self):
        for t in ("domain", "url", "ip", "hash"):
            _, _, _, f = risk.compute_explainable_risk_score(t, "Unknown", False, 0.3, 0.4, 1, 0, 1.0)
            self.assertAlmostEqual(sum(x.get("renormalized_weight", 0) for x in f.values()), 1.0, places=3)

    def test_score_bounded(self):
        hi = risk.compute_explainable_risk_score("domain", "C2", True, 1, 1, 99, 99, 1)[0]
        lo = risk.compute_explainable_risk_score("domain", "Unknown", False, 0, 0, 1, 0, 0)[0]
        self.assertEqual(hi, 100.0)
        self.assertTrue(0 <= lo < 10)

    def test_ml_off_without_model(self):
        _, _, _, f = risk.compute_explainable_risk_score("domain", "Unknown", False, 0, None, 1, 0, 1)
        self.assertFalse(f["ml"]["available"])


class TestEngine(unittest.TestCase):
    def test_unseen_hash_is_unknown(self):
        conn = fresh_conn()
        r = engine.analyze_ioc(conn, "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual((r["verdict"], r["category"]), ("Unknown", "Unknown"))
        self.assertIsNone(r["mitre"])
        self.assertFalse(r["ml_available"])

    def test_phishing_domain_end_to_end(self):
        conn = fresh_conn()
        r = engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")
        self.assertEqual(r["category"], "Phishing")
        self.assertGreaterEqual(r["risk_score"], 60)
        self.assertEqual(r["mitre"]["id"], "T1566")
        self.assertIsNotNone(r["alert_id"])

    def test_benign_domain(self):
        r = engine.analyze_ioc(fresh_conn(), "wikipedia.org")
        self.assertEqual(r["verdict"], "Benign")
        self.assertIsNone(r["alert_id"])

    def test_upsert_increments_sightings_no_duplicate_alert(self):
        conn = fresh_conn()
        a = engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")
        b = engine.analyze_ioc(conn, "SECURE-login-verify-account-x7k2q9zpw.xyz")
        self.assertEqual((a["sightings"], b["sightings"]), (1, 2))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
        self.assertEqual(a["alert_id"], b["alert_id"])

    def test_resolved_alert_reopens_as_new_alert(self):
        conn = fresh_conn()
        a = engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")
        conn.execute("UPDATE alerts SET status='Resolved' WHERE id=?", (a["alert_id"],)); conn.commit()
        b = engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")
        self.assertNotEqual(a["alert_id"], b["alert_id"])

    def test_recency_decays(self):
        conn = fresh_conn()
        engine.analyze_ioc(conn, "wikipedia.org")
        old = db.now_str(datetime.now(timezone.utc) - timedelta(days=14))
        conn.execute("UPDATE iocs SET last_seen=?", (old,)); conn.commit()
        r = engine.analyze_ioc(conn, "wikipedia.org")
        self.assertAlmostEqual(r["factors"]["recency"]["val"], 0.5, places=2)

    def test_feed_ip_is_malicious_c2_with_alert(self):
        conn = fresh_conn()
        r = engine.analyze_ioc(conn, "192.0.2.45", source="abuse.ch Feodo Tracker", source_category="C2")
        self.assertEqual((r["verdict"], r["category"], r["mitre"]["id"]), ("Malicious", "C2", "T1071"))
        self.assertGreaterEqual(r["risk_score"], 60)
        again = engine.analyze_ioc(conn, "192.0.2.45")              # manual lookup afterwards still sees the feed hit
        self.assertTrue(again["in_feed"])

    def test_works_without_model(self):
        with mock.patch.object(ml, "load_model", return_value=None):
            r = engine.analyze_ioc(fresh_conn(), "secure-login-verify-account-x7k2q9zpw.xyz")
        self.assertFalse(r["ml_available"])

    def test_xss_and_sqli_strings_rejected_or_stored_inert(self):
        conn = fresh_conn()
        for s in ["<script>alert(1)</script>", "'; DROP TABLE iocs;--"]:
            with self.assertRaises(ValueError):
                engine.analyze_ioc(conn, s)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0], 0)
        engine.analyze_ioc(conn, "http://x.example.com/?q=<script>alert(1)</script>".replace("<", "%3C").replace(">", "%3E"))


class TestMitreHash(unittest.TestCase):
    def test_malicious_hash_maps_to_execution_technique(self):
        import mitre
        self.assertEqual(mitre.map_technique("Malware", "hash", "Malicious"), "T1059")
        self.assertIsNone(mitre.map_technique("Unknown", "hash", "Unknown"))
        self.assertEqual(mitre.describe("T1486")["tactic"], "Impact")
        self.assertEqual(mitre.describe("T1059")["name"], "Command and Scripting Interpreter")

    def test_feed_hash_end_to_end(self):
        r = engine.analyze_ioc(fresh_conn(), "d41d8cd98f00b204e9800998ecf8427e",
                               source="abuse.ch URLhaus", source_category="Malware")
        self.assertEqual((r["verdict"], r["mitre"]["id"]), ("Malicious", "T1059"))


class TestExport(unittest.TestCase):
    def _rows(self):
        conn = fresh_conn()
        for v in ["secure-login-verify-account-x7k2q9zpw.xyz", "wikipedia.org", "192.0.2.45", "http://evil.example.com/a.exe",
                  "d41d8cd98f00b204e9800998ecf8427e"]:
            engine.analyze_ioc(conn, v, source="abuse.ch Feodo Tracker" if v == "192.0.2.45" else None,
                               source_category="C2" if v == "192.0.2.45" else None)
        return conn.execute("SELECT * FROM iocs").fetchall()

    def test_csv_has_header_rows_and_blocks_formula_injection(self):
        out = exporter.iocs_to_csv(self._rows()).splitlines()
        self.assertEqual(out[0].split(",")[0], "value")
        self.assertEqual(len(out), 6)
        self.assertEqual(exporter.csv_safe("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(exporter.csv_safe("@x"), "'@x")
        self.assertEqual(exporter.csv_safe("example.com"), "example.com")

    def test_stix_bundle_structure_and_patterns(self):
        b = exporter.iocs_to_stix(self._rows())
        self.assertEqual(b["type"], "bundle")
        pats = {o["name"]: o["pattern"] for o in b["objects"]}
        self.assertEqual(pats["192.0.2.45"], "[ipv4-addr:value = '192.0.2.45']")
        self.assertEqual(pats["wikipedia.org"], "[domain-name:value = 'wikipedia.org']")
        self.assertEqual(pats["d41d8cd98f00b204e9800998ecf8427e"], "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']")
        self.assertTrue(pats["evil.example.com/a.exe"].startswith("[url:value = 'http://evil.example.com"))
        ids = [o["id"] for o in b["objects"]]
        self.assertEqual(ids, [o["id"] for o in exporter.iocs_to_stix(self._rows())["objects"]])      # stable ids
        c2 = next(o for o in b["objects"] if o["name"] == "192.0.2.45")
        self.assertEqual(c2["external_references"][0]["external_id"], "T1071")

    def test_stix_validates_with_stix2_library(self):
        try:
            import stix2
        except ImportError:
            self.skipTest("stix2 not installed")
        parsed = stix2.parse(exporter.iocs_to_stix(self._rows()), allow_custom=False)
        self.assertEqual(len(parsed.objects), 5)

    def test_quote_escaped_in_pattern(self):
        self.assertEqual(exporter.stix_pattern("domain", "a'b.com"), "[domain-name:value = 'a\\'b.com']")


class TestEnrichment(unittest.TestCase):
    class Resp:
        def __init__(self, code, data): self.status_code, self._d = code, data
        def json(self): return self._d

    def setUp(self):
        enrichment.clear_cache()
        self._keys = (config.VT_API_KEY, config.ABUSEIPDB_API_KEY)

    def tearDown(self):
        config.VT_API_KEY, config.ABUSEIPDB_API_KEY = self._keys
        enrichment.clear_cache()

    def _vt(self, m=10, s=0):
        return self.Resp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": m, "suspicious": s, "harmless": 50, "undetected": 5}}}})

    def test_disabled_without_keys_and_factor_absent(self):
        config.VT_API_KEY = config.ABUSEIPDB_API_KEY = ""
        self.assertFalse(enrichment.enabled())
        r = engine.analyze_ioc(fresh_conn(), "paypal-update-center.com", enrich=True)
        self.assertNotIn("intel", r["factors"])
        self.assertIsNone(r["intel"])
        self.assertFalse(r["intel_enabled"])

    def test_vt_adds_intel_factor_and_weights_still_sum_to_one(self):
        config.VT_API_KEY = "k"
        with mock.patch.object(enrichment.requests, "get", return_value=self._vt(10)) as g:
            r = engine.analyze_ioc(fresh_conn(), "paypal-update-center.com", enrich=True)
        self.assertEqual(g.call_args.kwargs["headers"]["x-apikey"], "k")
        self.assertEqual(r["factors"]["intel"]["val"], 1.0)
        self.assertEqual(r["factors"]["intel"]["sources"]["virustotal"]["malicious"], 10)
        self.assertAlmostEqual(sum(x.get("renormalized_weight", 0) for x in r["factors"].values()), 1.0, places=2)
        self.assertTrue(r["intel_enabled"])

    def test_vt_malicious_hash_becomes_malicious_with_mitre(self):
        config.VT_API_KEY = "k"
        with mock.patch.object(enrichment.requests, "get", return_value=self._vt(40)):
            r = engine.analyze_ioc(fresh_conn(), "d41d8cd98f00b204e9800998ecf8427e", enrich=True)
        self.assertEqual((r["category"], r["mitre"]["id"]), ("Malware", "T1059"))
        self.assertIn(r["verdict"], ("Malicious", "Suspicious"))
        self.assertNotEqual(r["verdict"], "Unknown")

    def test_abuseipdb_for_ip(self):
        config.ABUSEIPDB_API_KEY = "k"
        resp = self.Resp(200, {"data": {"abuseConfidenceScore": 95, "totalReports": 120}})
        with mock.patch.object(enrichment.requests, "get", return_value=resp) as g:
            r = engine.analyze_ioc(fresh_conn(), "192.0.2.77", enrich=True)
        self.assertIn("abuseipdb", r["factors"]["intel"]["sources"])
        self.assertAlmostEqual(r["factors"]["intel"]["val"], 0.95)
        self.assertEqual(g.call_args.kwargs["params"]["ipAddress"], "192.0.2.77")

    def test_failures_never_break_analysis(self):
        import requests
        config.VT_API_KEY = "k"
        for effect in (requests.Timeout(), requests.ConnectionError("down")):
            enrichment.clear_cache()
            with mock.patch.object(enrichment.requests, "get", side_effect=effect):
                r = engine.analyze_ioc(fresh_conn(), "wikipedia.org", enrich=True)
            self.assertNotIn("intel", r["factors"])
        for resp in (self.Resp(404, {}), self.Resp(429, {}), self.Resp(200, {"unexpected": 1})):
            enrichment.clear_cache()
            with mock.patch.object(enrichment.requests, "get", return_value=resp):
                self.assertIsNone(engine.analyze_ioc(fresh_conn(), "wikipedia.org", enrich=True)["intel"])

    def test_results_are_cached(self):
        config.VT_API_KEY = "k"
        with mock.patch.object(enrichment.requests, "get", return_value=self._vt(1)) as g:
            engine.analyze_ioc(fresh_conn(), "wikipedia.org", enrich=True)
            engine.analyze_ioc(fresh_conn(), "wikipedia.org", enrich=True)
        self.assertEqual(g.call_count, 1)

    def test_not_called_unless_requested_or_during_feed_sync(self):
        config.VT_API_KEY = "k"
        with mock.patch.object(enrichment.requests, "get", side_effect=AssertionError("must not be called")):
            engine.analyze_ioc(fresh_conn(), "wikipedia.org")                      # enrich defaults to False
            conn = fresh_conn()
            with mock.patch.object(feeds, "_fetch", side_effect=RuntimeError("offline")):
                feeds.sync_all(conn, "tester")


class TestWebhook(unittest.TestCase):
    def setUp(self):
        self._cfg = (config.WEBHOOK_URL, config.WEBHOOK_SECRET, config.WEBHOOK_MIN_SEVERITY)

    def tearDown(self):
        config.WEBHOOK_URL, config.WEBHOOK_SECRET, config.WEBHOOK_MIN_SEVERITY = self._cfg

    def test_signature_and_payload(self):
        import hashlib, hmac
        config.WEBHOOK_SECRET = "s3cret"
        with mock.patch.object(webhook.requests, "post") as post:
            webhook._deliver("https://example.invalid/hook", {"id": 1, "severity": "Critical"})
        kw = post.call_args.kwargs
        self.assertEqual(kw["headers"]["X-ThreatLens-Signature"],
                         "sha256=" + hmac.new(b"s3cret", kw["data"], hashlib.sha256).hexdigest())
        self.assertEqual(json.loads(kw["data"])["event"], "alert.created")

    def test_severity_filter_and_disabled(self):
        config.WEBHOOK_URL = ""
        self.assertFalse(webhook.notify_alert({"severity": "Critical"}))
        config.WEBHOOK_URL = "https://example.invalid/hook"
        with mock.patch.object(webhook._pool, "submit") as sub:
            self.assertFalse(webhook.notify_alert({"severity": "High"}))        # default minimum is Critical
            self.assertTrue(webhook.notify_alert({"severity": "Critical"}))
            config.WEBHOOK_MIN_SEVERITY = "High"
            self.assertTrue(webhook.notify_alert({"severity": "High"}))
        self.assertEqual(sub.call_count, 2)

    def test_delivery_failure_is_swallowed(self):
        import requests
        with mock.patch.object(webhook.requests, "post", side_effect=requests.ConnectionError("down")):
            webhook._deliver("https://example.invalid/hook", {"id": 1})

    def test_engine_fires_once_per_new_alert_only(self):
        config.WEBHOOK_URL = "https://example.invalid/hook"
        config.WEBHOOK_MIN_SEVERITY = "High"
        conn = fresh_conn()
        with mock.patch.object(webhook._pool, "submit") as sub:
            engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")
            engine.analyze_ioc(conn, "secure-login-verify-account-x7k2q9zpw.xyz")   # refreshes the open alert, no new webhook
            engine.analyze_ioc(conn, "wikipedia.org")                                # no alert
        self.assertEqual(sub.call_count, 1)
        self.assertEqual(sub.call_args.args[2]["ioc"], "secure-login-verify-account-x7k2q9zpw.xyz")


class TestRateLimiter(unittest.TestCase):
    def setUp(self):
        self._lim = config.RATE_LIMIT_PER_MIN
        ratelimit.reset()

    def tearDown(self):
        config.RATE_LIMIT_PER_MIN = self._lim
        ratelimit.reset()

    def test_blocks_after_budget_and_separates_users(self):
        config.RATE_LIMIT_PER_MIN = 3
        self.assertTrue(all(ratelimit.check("a") is None for _ in range(3)))
        wait = ratelimit.check("a")
        self.assertTrue(wait and 1 <= wait <= 61)
        self.assertIsNone(ratelimit.check("b"))
        self.assertIsNotNone(ratelimit.check("b", cost=3))                          # batch cost counts per indicator

    def test_zero_disables(self):
        config.RATE_LIMIT_PER_MIN = 0
        self.assertTrue(all(ratelimit.check("a") is None for _ in range(500)))


class TestFeeds(unittest.TestCase):
    def test_parsers_skip_comments(self):
        u = '# comment\n"1","2026-01-01","http://a.invalid/x","online","","malware_download","","",""\n"2","d","http://b.invalid/","offline","","","","",""\n'
        self.assertEqual(feeds.parse_urlhaus(u), ["http://a.invalid/x"])
        f = "# c\nfirst_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2026-01-01,192.0.2.9,443,online,2026-01-02,Emotet\n"
        self.assertEqual(feeds.parse_feodo(f), ["192.0.2.9"])

    def _sync_with(self, fetch):
        conn = fresh_conn()
        with mock.patch.object(feeds, "_fetch", fetch):
            return conn, feeds.sync_all(conn, "tester")

    def test_http_410_falls_back_to_offline_dataset(self):
        import requests
        def boom(url): raise requests.HTTPError("410 Gone")
        conn, res = self._sync_with(boom)
        self.assertTrue(all(r["mode"] == "fallback" and r["accepted"] > 0 for r in res))
        self.assertGreater(conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='FEED_FALLBACK'").fetchone()[0], 0)
        self.assertIn("Fallback", conn.execute("SELECT status FROM threat_sources LIMIT 1").fetchone()[0])

    def test_timeout_and_malformed_payload_fall_back(self):
        import requests
        for fetch in (lambda u: (_ for _ in ()).throw(requests.Timeout()), lambda u: "# only comments\n"):
            conn, res = self._sync_with(fetch)
            self.assertTrue(all(r["mode"] == "fallback" for r in res))

    def test_live_path_and_dedup(self):
        def fetch(url):
            return "# c\nfirst_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2026-01-01,192.0.2.9,443,online,x,Y\n" if "feodo" in url else \
                   '"1","d","http://a.invalid/x","online","","","","",""\n"2","d","not a url at all","online","","","","",""\n'
        conn = fresh_conn()
        with mock.patch.object(feeds, "_fetch", fetch):
            r1 = feeds.sync_all(conn); r2 = feeds.sync_all(conn)
        self.assertTrue(all(r["mode"] == "live" for r in r1))
        self.assertEqual(next(r for r in r1 if "URLhaus" in r["feed"])["rejected"], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0], 2)          # no duplicates
        self.assertEqual(conn.execute("SELECT sightings FROM iocs WHERE value='192.0.2.9'").fetchone()[0], 2)


class TestAuth(unittest.TestCase):
    def test_scrypt_roundtrip_and_unique_salts(self):
        h1, s1 = auth.hash_password("correct horse"); h2, s2 = auth.hash_password("correct horse")
        self.assertNotEqual(s1, s2); self.assertNotEqual(h1, h2)
        self.assertEqual(len(bytes.fromhex(s1)), 16)
        self.assertTrue(auth.verify_password("correct horse", h1, s1))
        self.assertFalse(auth.verify_password("wrong", h1, s1))
        self.assertFalse(auth.verify_password("x", "garbage", s1))

    def test_lockout_after_five_failures_and_expiry(self):
        conn = fresh_conn(); auth.create_user(conn, "alice", "s3cretpass!")
        for _ in range(4):
            self.assertIsNone(auth.login(conn, "alice", "bad"))
        self.assertIsNone(auth.login(conn, "alice", "bad"))                 # 5th failure -> locked
        with self.assertRaises(auth.LockedOut):
            auth.login(conn, "alice", "s3cretpass!")                         # even the right password is refused
        conn.execute("UPDATE users SET locked_until=?", (db.now_str(datetime.now(timezone.utc) - timedelta(seconds=1)),)); conn.commit()
        self.assertIsNotNone(auth.login(conn, "alice", "s3cretpass!"))      # lock expired

    def test_success_resets_counter_and_unknown_user(self):
        conn = fresh_conn(); auth.create_user(conn, "bob", "s3cretpass!")
        for _ in range(3): auth.login(conn, "bob", "bad")
        self.assertIsNotNone(auth.login(conn, "bob", "s3cretpass!"))
        self.assertEqual(conn.execute("SELECT failed_attempts FROM users").fetchone()[0], 0)
        self.assertIsNone(auth.login(conn, "nobody", "whatever1"))

    def test_jwt(self):
        import jwt as pyjwt
        t = auth.create_token("alice", "analyst")
        self.assertEqual(auth.decode_token(t)["sub"], "alice")
        exp = auth.decode_token(t)["exp"] - auth.decode_token(t)["iat"]
        self.assertEqual(exp, 8 * 3600)
        with self.assertRaises(pyjwt.PyJWTError): auth.decode_token(t[:-3] + "abc")
        expired = pyjwt.encode({"sub": "a", "role": "x", "exp": datetime.now(timezone.utc) - timedelta(seconds=5)},
                               config.get_jwt_secret(), algorithm="HS256")
        with self.assertRaises(pyjwt.ExpiredSignatureError): auth.decode_token(expired)

    def test_invites_are_single_use_when_max_uses_1(self):
        conn = fresh_conn()
        conn.execute("INSERT INTO invite_tokens (token,label,role,max_uses,created_at) VALUES ('tl_x','t','viewer',1,?)", (db.now_str(),)); conn.commit()
        self.assertEqual(auth.consume_invite(conn, "tl_x"), "viewer")
        self.assertIsNone(auth.consume_invite(conn, "tl_x"))
        self.assertIsNone(auth.consume_invite(conn, "nope"))


try:
    import fastapi, httpx            # noqa: F401
    HAVE_API = True
except ImportError:
    HAVE_API = False


@unittest.skipUnless(HAVE_API, "fastapi/httpx not installed - API tests skipped")
class TestRestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["THREATLENS_ADMIN_PASSWORD"] = "adminpass123"
        config.DB_PATH = os.path.join(_tmp, "api.db")
        from fastapi.testclient import TestClient
        import app as appmod
        cls.client = TestClient(appmod.app); cls.client.__enter__()

    @classmethod
    def tearDownClass(cls): cls.client.__exit__(None, None, None)

    def hdr(self, u="admin", p="adminpass123"):
        t = self.client.post("/api/auth/login", json={"username": u, "password": p}).json()["access_token"]
        return {"Authorization": f"Bearer {t}"}

    def test_lifecycle(self):
        c = self.client
        self.assertEqual(c.get("/api/health").status_code, 200)
        self.assertEqual(c.get("/api/stats").status_code, 401)
        h = self.hdr()
        r = c.post("/api/iocs/analyze", json={"indicator": "secure-login-verify-account-x7k2q9zpw.xyz"}, headers=h)
        self.assertEqual(r.status_code, 200); aid = r.json()["alert_id"]; self.assertIsNotNone(aid)
        self.assertEqual(c.post("/api/iocs/analyze", json={"indicator": "bad value"}, headers=h).status_code, 400)
        self.assertGreaterEqual(c.get("/api/iocs?q=secure", headers=h).json()["total"], 1)
        self.assertIn("distribution", c.get("/api/stats", headers=h).json())
        self.assertEqual(c.patch(f"/api/alerts/{aid}", json={"status": "Investigating"}, headers=h).json()["status"], "Investigating")
        self.assertEqual(c.patch(f"/api/alerts/{aid}", json={"status": "Bogus"}, headers=h).status_code, 400)
        self.assertEqual(c.get("/api/alerts", headers=h).status_code, 200)
        self.assertEqual(c.get("/api/auth/me", headers=h).json()["role"], "admin")

    def test_rbac_invites_and_lockout(self):
        c = self.client; h = self.hdr()
        inv = c.post("/api/invites", json={"label": "eval", "role": "viewer", "max_uses": 1}, headers=h).json()["token"]
        self.assertEqual(c.post("/api/auth/register", json={"username": "viewer1", "password": "viewerpass1", "invite_token": inv}).status_code, 201)
        self.assertEqual(c.post("/api/auth/register", json={"username": "viewer2", "password": "viewerpass2", "invite_token": inv}).status_code, 403)
        hv = self.hdr("viewer1", "viewerpass1")
        self.assertEqual(c.post("/api/iocs/analyze", json={"indicator": "example.com"}, headers=hv).status_code, 403)
        self.assertEqual(c.post("/api/feeds/sync", headers=hv).status_code, 403)
        self.assertEqual(c.get("/api/auditlogs", headers=hv).status_code, 403)
        self.assertEqual(c.get("/api/iocs", headers=hv).status_code, 200)
        for _ in range(5): c.post("/api/auth/login", json={"username": "viewer1", "password": "bad"})
        self.assertEqual(c.post("/api/auth/login", json={"username": "viewer1", "password": "viewerpass1"}).status_code, 429)

    def test_batch_analyze_and_latency_header(self):
        c = self.client; h = self.hdr()
        r = c.post("/api/iocs/analyze", json={"indicators": ["facevook.com", "google.com", "bad value", "192.0.2.77"]}, headers=h)
        self.assertEqual(r.status_code, 200)
        b = r.json()
        self.assertEqual((b["submitted"], b["analysed"], b["rejected"]), (4, 3, 1))
        self.assertEqual(b["errors"][0]["indicator"], "bad value")
        self.assertIn("X-Process-Time-ms", r.headers)
        self.assertGreater(float(r.headers["X-Process-Time-ms"]), 0)
        self.assertEqual(c.post("/api/iocs/analyze", json={"indicator": "a.com", "indicators": ["b.com"]}, headers=h).status_code, 422)
        self.assertEqual(c.post("/api/iocs/analyze", json={}, headers=h).status_code, 422)
        self.assertEqual(c.post("/api/iocs/analyze", json={"indicators": ["x.com"] * 101}, headers=h).status_code, 422)
        self.assertEqual(c.post("/api/iocs/analyze", json={"indicators": ["x.com"], "category": "Nope"}, headers=h).status_code, 400)
        self.assertTrue(any(l["action"] == "IOC_BATCH_ANALYSIS" for l in c.get("/api/auditlogs", headers=h).json()))

    def test_export_endpoints_and_rate_limit(self):
        c = self.client; h = self.hdr()
        c.post("/api/iocs/analyze", json={"indicators": ["secure-login-verify-account-x7k2q9zpw.xyz", "wikipedia.org"]}, headers=h)
        r = c.get("/api/iocs?format=csv&q=secure", headers=h)
        self.assertEqual((r.status_code, r.headers["content-type"].split(";")[0]), (200, "text/csv"))
        self.assertIn("attachment", r.headers["content-disposition"])
        self.assertTrue(r.text.startswith("value,type,category"))
        self.assertIn("secure-login", r.text)
        self.assertNotIn("wikipedia.org", r.text)                                   # filters apply to exports
        r = c.get("/api/iocs?format=stix&verdict=Malicious", headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["type"], "bundle")
        self.assertIn("stix", r.headers["content-type"])
        self.assertEqual(c.get("/api/iocs?format=pdf", headers=h).status_code, 422)
        self.assertEqual(c.get("/api/iocs?format=csv").status_code, 401)             # exports need a token
        a = c.get("/api/alerts?format=csv", headers=h)
        self.assertEqual(a.status_code, 200)
        self.assertTrue(a.text.startswith("id,ioc_value,severity"))
        acts = [l["action"] for l in c.get("/api/auditlogs", headers=h).json()]
        self.assertIn("EXPORT_IOCS", acts)
        self.assertIn("EXPORT_ALERTS", acts)
        old = config.RATE_LIMIT_PER_MIN; config.RATE_LIMIT_PER_MIN = 2; ratelimit.reset()
        try:
            ok = [c.post("/api/iocs/analyze", json={"indicator": "example.com"}, headers=h).status_code for _ in range(2)]
            blocked = c.post("/api/iocs/analyze", json={"indicator": "example.com"}, headers=h)
            self.assertEqual(ok, [200, 200])
            self.assertEqual(blocked.status_code, 429)
            self.assertIn("Retry-After", blocked.headers)
        finally:
            config.RATE_LIMIT_PER_MIN = old; ratelimit.reset()

    def test_feed_sync_offline_fallback(self):
        import requests
        h = self.hdr()
        with mock.patch.object(feeds.requests, "get", side_effect=requests.ConnectionError("offline")), \
             mock.patch.object(feeds.time, "sleep"):
            r = self.client.post("/api/feeds/sync", headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(all(x["mode"] == "fallback" for x in r.json()["results"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
