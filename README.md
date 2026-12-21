# ThreatLens - Cyber Threat Intelligence triage platform

Lightweight, explainable CTI workstation: FastAPI + SQLite + 300-tree Random Forest + vanilla-JS SPA.

## Quick start
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python train.py                  # builds model.joblib and metrics.json (see note on data below)
python verify_platform.py        # test-suite (55 tests; API tests need fastapi + httpx; `pip install stix2` enables the STIX validator test)
uvicorn app:app --host 127.0.0.1 --port 8000
```
On first start an `admin` user is created; its random password is printed once in the console
(or set `THREATLENS_ADMIN_PASSWORD` beforehand). Open http://127.0.0.1:8000, sign in, then
*Admin -> Create invite* to onboard evaluators (`/?invite=<token>` pre-fills the invite form).
Run `python seed_demo.py` to load demo data (uses the offline fallback feeds when offline).

## Batch analysis and latency
`POST /api/iocs/analyze` accepts either `{"indicator": "..."}` or `{"indicators": ["...", "..."]}` (up to 100).
The batch response lists `results` and per-item `errors`. Every response carries an `X-Process-Time-ms`
header; run `python benchmark.py` to measure per-indicator engine latency on your machine.

## Advanced features
| Feature | How to use it |
|---|---|
| **CSV / STIX 2.1 export** | `GET /api/iocs?format=csv` or `format=stix` (same `q` and `verdict` filters, up to 5000 rows); `GET /api/alerts?format=csv`. Buttons on the Indicators and Alerts tabs. CSV cells are protected against spreadsheet formula injection; STIX bundles validate with the `stix2` library. |
| **Threat-intel enrichment** | Set `VT_API_KEY` (VirusTotal) and/or `ABUSEIPDB_API_KEY`. A 7th `intel` factor (base weight 0.20) is added to the score only when a lookup returns data, so with no keys the score is exactly the 6-factor score. Used on single analysis only (not batch or feed sync) to protect free-tier quotas; results are cached for 1 hour. |
| **Alert webhook** | Set `THREATLENS_WEBHOOK_URL` (and optionally `THREATLENS_WEBHOOK_SECRET` for an `X-ThreatLens-Signature: sha256=...` HMAC, and `THREATLENS_WEBHOOK_MIN_SEVERITY` = `High` or `Critical`). One JSON POST per NEW alert, delivered in the background. |
| **Rate limiting** | `THREATLENS_RATE_LIMIT_PER_MIN` (default 120 indicators per user per minute, 0 disables). Exceeding it returns HTTP 429 with `Retry-After`. In-memory, per worker process. |
| **Model evaluation** | `python evaluate.py` (or `--csv labelled.csv`): 5-fold cross-validation of Random Forest vs Gradient Boosting, Decision Tree and Logistic Regression, hold-out confusion matrix, permutation importance. Writes `evaluation.md` / `evaluation.json`. |
| **Docker** | `docker build -t threatlens .` then `docker run -p 127.0.0.1:8000:8000 -v threatlens-data:/data -e THREATLENS_ADMIN_PASSWORD=ChangeMe123 threatlens`. The model is trained on first start and the database lives in the `/data` volume. |

## Layout
| File | Role |
|---|---|
| `app.py` | FastAPI app, 13 REST endpoints, role checks, security headers, serves the SPA |
| `engine.py` | One analysis: parse -> rules + ML -> score -> MITRE -> persist -> alert |
| `ioc.py` | Validation, de-fanging, type detection (ip/domain/url/hash) |
| `rules.py` | Six lexical rules + brand-typosquat detection |
| `ml.py` / `train.py` | 8 lexical features; Random Forest training and inference |
| `risk.py` | Dynamic weight renormalisation, 0-100 score, factors_json, verdict |
| `mitre.py` | ATT&CK technique mapping |
| `feeds.py` | abuse.ch URLhaus/Feodo sync with retry and offline fallback |
| `auth.py` | scrypt, JWT (8 h), persistent lockout (5 fails -> 5 min), invites |
| `database.py` | Schema (6 tables), indexes, audit helper |
| `static/` | Single-page UI (all dynamic text inserted via `textContent`) |
| `exporter.py` / `enrichment.py` / `webhook.py` / `ratelimit.py` | CSV+STIX export, VirusTotal/AbuseIPDB lookups, alert webhook, rate limiter |
| `evaluate.py` / `benchmark.py` | Model comparison report; latency benchmark |
| `verify_platform.py` | Unit + API tests |

## Configuration (environment variables)
`THREATLENS_DB`, `THREATLENS_MODEL`, `THREATLENS_JWT_SECRET`, `THREATLENS_ADMIN_PASSWORD`,
`THREATLENS_SCRYPT_N` (default 16384), `ABUSE_CH_AUTH_KEY` (abuse.ch now requires an Auth-Key for most feeds), `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATLENS_WEBHOOK_URL`, `THREATLENS_WEBHOOK_SECRET`, `THREATLENS_WEBHOOK_MIN_SEVERITY`, `THREATLENS_RATE_LIMIT_PER_MIN`.

## Data note
`train.py` ships a **synthetic** training set so the project runs offline. Its metrics demonstrate the pipeline,
not real-world accuracy. For a real evaluation: `python train.py --csv labelled.csv` (columns `domain,label`,
label 1 = malicious) built from e.g. Tranco (benign) and PhishTank / URLhaus hostnames (malicious).
`data/fallback_feeds.json` contains only RFC 5737 documentation IPs and reserved `.invalid`/`.test` names.

## Deployment (Ubuntu)
Run Uvicorn on 127.0.0.1 behind `cloudflared tunnel` (see the report, chapter 10.1). Lockout state is stored in
SQLite, so multiple Uvicorn workers share it.
