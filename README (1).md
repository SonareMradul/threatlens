# ThreatLens - Cyber Threat Intelligence triage platform

Lightweight, explainable CTI workstation: FastAPI + SQLite + 300-tree Random Forest + vanilla-JS SPA.

## Quick start
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python train.py                  # builds model.joblib and metrics.json (see note on data below)
python verify_platform.py        # test-suite (34 tests; API tests need fastapi + httpx)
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
| `verify_platform.py` | Unit + API tests |

## Configuration (environment variables)
`THREATLENS_DB`, `THREATLENS_MODEL`, `THREATLENS_JWT_SECRET`, `THREATLENS_ADMIN_PASSWORD`,
`THREATLENS_SCRYPT_N` (default 16384), `ABUSE_CH_AUTH_KEY` (abuse.ch now requires an Auth-Key for most feeds).

## Data note
`train.py` ships a **synthetic** training set so the project runs offline. Its metrics demonstrate the pipeline,
not real-world accuracy. For a real evaluation: `python train.py --csv labelled.csv` (columns `domain,label`,
label 1 = malicious) built from e.g. Tranco (benign) and PhishTank / URLhaus hostnames (malicious).
`data/fallback_feeds.json` contains only RFC 5737 documentation IPs and reserved `.invalid`/`.test` names.

## Deployment (Ubuntu)
Run Uvicorn on 127.0.0.1 behind `cloudflared tunnel` (see the report, chapter 10.1). Lockout state is stored in
SQLite, so multiple Uvicorn workers share it.
