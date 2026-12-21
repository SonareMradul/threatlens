"""Measure end-to-end engine latency per indicator type:  python benchmark.py [N]
Uses a throw-away database, so your real threatlens.db is untouched."""
import os
import statistics
import sys
import tempfile
import time

os.environ["THREATLENS_DB"] = os.path.join(tempfile.mkdtemp(prefix="tl_bench_"), "bench.db")

import database as db  # noqa: E402
import engine  # noqa: E402
import ml  # noqa: E402

SAMPLES = {
    "domain": ["paypal-update-center.com", "google.com", "secure-login-verify-account-x7k2q9zpw.xyz", "wikipedia.org"],
    "url": ["http://evil.example.com/a.exe", "https://bad.site.xyz/x?id=1"],
    "ip": ["192.0.2.45", "198.51.100.7"],
    "hash": ["d41d8cd98f00b204e9800998ecf8427e"],
}


def main(n: int) -> None:
    db.init_db()
    conn = db.get_conn()
    print("model loaded:", ml.load_model() is not None)
    for raw in sum(SAMPLES.values(), []):      # warm-up (model load, caches)
        engine.analyze_ioc(conn, raw)
    print(f"{'type':<8}{'n':>6}{'mean ms':>10}{'p95 ms':>10}{'max ms':>10}")
    allt = []
    for typ, items in SAMPLES.items():
        times = []
        for i in range(n):
            t0 = time.perf_counter()
            engine.analyze_ioc(conn, items[i % len(items)])
            times.append((time.perf_counter() - t0) * 1000)
        allt += times
        times.sort()
        print(f"{typ:<8}{n:>6}{statistics.mean(times):>10.2f}{times[int(len(times) * .95) - 1]:>10.2f}{times[-1]:>10.2f}")
    allt.sort()
    print(f"{'all':<8}{len(allt):>6}{statistics.mean(allt):>10.2f}{allt[int(len(allt) * .95) - 1]:>10.2f}{allt[-1]:>10.2f}")
    print("target from report: < 15 ms per query ->", "PASS" if allt[int(len(allt) * .95) - 1] < 15 else "CHECK")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 200)
