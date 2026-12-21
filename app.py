"""ThreatLens - FastAPI service (13 REST endpoints + static SPA).
Run:  uvicorn app:app --host 127.0.0.1 --port 8000
"""
import json
import os
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, model_validator

import auth
import config
import database as db
import engine
import exporter
import feeds
import ratelimit
from ioc import parse_ioc

bearer = HTTPBearer(auto_error=False)


def bootstrap_admin() -> None:
    conn = db.get_conn()
    try:
        if conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0:
            pw = os.environ.get("THREATLENS_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
            auth.create_user(conn, "admin", pw, "admin")
            if not os.environ.get("THREATLENS_ADMIN_PASSWORD"):
                print(f"[ThreatLens] First run: created user 'admin' with password: {pw}  (shown once)")
    finally:
        conn.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    bootstrap_admin()
    yield


app = FastAPI(title="ThreatLens", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    started = time.perf_counter()
    resp = await call_next(request)
    resp.headers["X-Process-Time-ms"] = f"{(time.perf_counter() - started) * 1000:.2f}"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else resp.headers.get("Cache-Control", "no-cache")
    return resp


def get_db():
    conn = db.get_conn()
    try:
        yield conn
    finally:
        conn.close()


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None:
        raise HTTPException(401, "Missing bearer token")
    try:
        data = auth.decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")
    return {"username": data["sub"], "role": data["role"]}


def require(*roles: str):
    def dep(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(403, "Insufficient role")
        return user
    return dep


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


# ---------- models ----------
class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class RegisterIn(LoginIn):
    invite_token: str = Field(max_length=128)


MAX_BATCH = 100


class AnalyzeIn(BaseModel):
    """Single submission (`indicator`) or batch submission (`indicators`, up to 100)."""
    indicator: str | None = Field(default=None, min_length=1, max_length=2048)
    indicators: list[str] | None = Field(default=None, min_length=1, max_length=MAX_BATCH)
    category: str | None = None          # optional analyst-supplied category

    @model_validator(mode="after")
    def exactly_one(self):
        if (self.indicator is None) == (self.indicators is None):
            raise ValueError("provide exactly one of 'indicator' or 'indicators'")
        return self


class AlertPatch(BaseModel):
    status: str | None = None
    notes: str | None = Field(default=None, max_length=2000)


class InviteIn(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    role: str = "analyst"
    max_uses: int = Field(default=1, ge=1, le=1000)


# ---------- 1. health ----------
@app.get("/api/health")
def health(conn: sqlite3.Connection = Depends(get_db)):
    import ml
    conn.execute("SELECT 1")
    return {"status": "ok", "database": "ok", "model_loaded": ml.load_model() is not None}


# ---------- auth ----------
@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, conn: sqlite3.Connection = Depends(get_db)):
    try:
        user = auth.login(conn, body.username, body.password)
    except auth.LockedOut as e:
        db.audit(conn, body.username, "LOGIN_LOCKED", "login while locked", client_ip(request))
        return JSONResponse({"detail": f"Account locked. Try again in {e.seconds}s."}, status_code=429,
                            headers={"Retry-After": str(e.seconds)})
    if user is None:
        db.audit(conn, body.username, "LOGIN_FAILED", "bad credentials", client_ip(request))
        raise HTTPException(401, "Invalid username or password")
    db.audit(conn, user["username"], "LOGIN_OK", "", client_ip(request))
    return {"access_token": auth.create_token(user["username"], user["role"]), "token_type": "bearer",
            "role": user["role"], "username": user["username"], "expires_in": config.JWT_HOURS * 3600}


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, conn: sqlite3.Connection = Depends(get_db)):
    try:
        auth.validate_new_credentials(body.username, body.password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    role = auth.consume_invite(conn, body.invite_token)
    if role is None:
        raise HTTPException(403, "Invalid, exhausted or revoked invite token")
    try:
        auth.create_user(conn, body.username, body.password, role)
    except sqlite3.IntegrityError:
        conn.execute("UPDATE invite_tokens SET used_count = used_count - 1 WHERE token = ?", (body.invite_token,))
        conn.commit()
        raise HTTPException(409, "Username already taken")
    db.audit(conn, body.username, "REGISTER", f"role={role}", client_ip(request))
    return {"username": body.username, "role": role}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return user


# ---------- IOCs ----------
@app.post("/api/iocs/analyze")
def analyze(body: AnalyzeIn, request: Request, user: dict = Depends(require("admin", "analyst")),
            conn: sqlite3.Connection = Depends(get_db)):
    wait = ratelimit.check(user["username"], len(body.indicators) if body.indicators is not None else 1)
    if wait:
        db.audit(conn, user["username"], "RATE_LIMITED", "analysis budget exceeded", client_ip(request))
        raise HTTPException(429, f"Rate limit exceeded. Try again in {wait}s.", headers={"Retry-After": str(wait)})
    if body.indicators is not None:
        results, errors = [], []
        for raw in body.indicators:
            try:
                results.append(engine.analyze_ioc(conn, raw, analyst_category=body.category))
            except ValueError as e:
                if body.category and "category must be" in str(e):
                    raise HTTPException(400, str(e))
                errors.append({"indicator": raw[:200], "error": str(e)})
        db.audit(conn, user["username"], "IOC_BATCH_ANALYSIS",
                 f"{len(results)} analysed, {len(errors)} rejected", client_ip(request))
        return {"submitted": len(body.indicators), "analysed": len(results), "rejected": len(errors),
                "results": results, "errors": errors}
    try:
        result = engine.analyze_ioc(conn, body.indicator, analyst_category=body.category, enrich=True)
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(conn, user["username"], "IOC_ANALYSIS",
             f"{result['value']} -> {result['risk_score']} {result['verdict']}", client_ip(request))
    return result


@app.get("/api/iocs")
def list_iocs(request: Request, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100), q: str = "",
              verdict: str = "", fmt: str = Query("json", alias="format", pattern="^(json|csv|stix)$"),
              user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    where, args = [], []
    if q:
        where.append("value LIKE ? ESCAPE '\\'")
        args.append("%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if verdict:
        where.append("verdict = ?")
        args.append(verdict)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    if fmt != "json":      # export: all matching rows (capped), same filters, no pagination
        rows = conn.execute(f"SELECT * FROM iocs {clause} ORDER BY last_seen DESC, id DESC LIMIT ?",
                            args + [config.EXPORT_MAX_ROWS]).fetchall()
        db.audit(conn, user["username"], "EXPORT_IOCS", f"{fmt}: {len(rows)} rows", client_ip(request))
        if fmt == "csv":
            return Response(exporter.iocs_to_csv(rows), media_type="text/csv",
                            headers={"Content-Disposition": 'attachment; filename="threatlens_iocs.csv"'})
        return JSONResponse(exporter.iocs_to_stix(rows), media_type="application/stix+json;version=2.1",
                            headers={"Content-Disposition": 'attachment; filename="threatlens_iocs.stix.json"'})
    total = conn.execute(f"SELECT COUNT(*) c FROM iocs {clause}", args).fetchone()["c"]
    rows = conn.execute(f"SELECT * FROM iocs {clause} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
                        args + [page_size, (page - 1) * page_size]).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["factors"] = json.loads(d.pop("factors_json"))
        items.append(d)
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@app.get("/api/stats")
def stats(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    one = lambda sql: conn.execute(sql).fetchone()[0]
    return {
        "total_iocs": one("SELECT COUNT(*) FROM iocs"),
        "mean_risk": round(one("SELECT COALESCE(AVG(risk_score),0) FROM iocs"), 1),
        "open_alerts": one("SELECT COUNT(*) FROM alerts WHERE status='Open'"),
        "distribution": {
            "Critical": one("SELECT COUNT(*) FROM iocs WHERE risk_score >= 80"),
            "High": one("SELECT COUNT(*) FROM iocs WHERE risk_score >= 60 AND risk_score < 80"),
            "Medium": one("SELECT COUNT(*) FROM iocs WHERE risk_score >= 30 AND risk_score < 60"),
            "Low": one("SELECT COUNT(*) FROM iocs WHERE risk_score < 30"),
        },
        "activity_7d": [dict(r) for r in conn.execute(
            "SELECT substr(last_seen,1,10) AS day, COUNT(*) AS count FROM iocs "
            "WHERE last_seen >= datetime('now','-7 days') GROUP BY day ORDER BY day").fetchall()],
    }


# ---------- alerts ----------
@app.get("/api/alerts")
def list_alerts(request: Request, status: str = "", fmt: str = Query("json", alias="format", pattern="^(json|csv)$"),
                user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    sql = ("SELECT a.*, i.verdict, i.category, i.mitre_technique FROM alerts a JOIN iocs i ON i.id = a.ioc_id "
           "WHERE a.risk_score >= ?")
    args: list = [config.ALERT_THRESHOLD]
    if status:
        sql += " AND a.status = ?"
        args.append(status)
    rows = conn.execute(sql + " ORDER BY a.risk_score DESC, a.id DESC LIMIT 500", args).fetchall()
    if fmt == "csv":
        db.audit(conn, user["username"], "EXPORT_ALERTS", f"csv: {len(rows)} rows", client_ip(request))
        return Response(exporter.alerts_to_csv(rows), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="threatlens_alerts.csv"'})
    return [dict(r) for r in rows]


TRANSITIONS = {"Open": {"Investigating", "Resolved"}, "Investigating": {"Resolved", "Open"}, "Resolved": {"Open"}}


@app.patch("/api/alerts/{alert_id}")
def patch_alert(alert_id: int, body: AlertPatch, request: Request,
                user: dict = Depends(require("admin", "analyst")), conn: sqlite3.Connection = Depends(get_db)):
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Alert not found")
    status = body.status or row["status"]
    if status not in TRANSITIONS:
        raise HTTPException(400, "status must be Open, Investigating or Resolved")
    if status != row["status"] and status not in TRANSITIONS[row["status"]]:
        raise HTTPException(409, f"Cannot move alert from {row['status']} to {status}")
    notes = body.notes if body.notes is not None else row["notes"]
    conn.execute("UPDATE alerts SET status=?, notes=?, updated_at=? WHERE id=?", (status, notes, db.now_str(), alert_id))
    conn.commit()
    db.audit(conn, user["username"], "ALERT_STATUS_UPDATE", f"alert {alert_id}: {row['status']} -> {status}", client_ip(request))
    return dict(conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone())


# ---------- feeds ----------
@app.post("/api/feeds/sync")
def sync_feeds(request: Request, user: dict = Depends(require("admin")), conn: sqlite3.Connection = Depends(get_db)):
    return {"results": feeds.sync_all(conn, user["username"])}


@app.get("/api/feeds/status")
def feed_status(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(get_db)):
    return [dict(r) for r in conn.execute("SELECT name, url, category, last_sync, ioc_count, status FROM threat_sources")]


# ---------- admin ----------
@app.post("/api/invites", status_code=201)
def create_invite(body: InviteIn, request: Request, user: dict = Depends(require("admin")),
                  conn: sqlite3.Connection = Depends(get_db)):
    if body.role not in ("admin", "analyst", "viewer"):
        raise HTTPException(400, "role must be admin, analyst or viewer")
    token = "tl_" + secrets.token_urlsafe(16)
    conn.execute("INSERT INTO invite_tokens (token,label,role,max_uses,created_at) VALUES (?,?,?,?,?)",
                 (token, body.label, body.role, body.max_uses, db.now_str()))
    conn.commit()
    db.audit(conn, user["username"], "INVITE_CREATED", f"{body.label} role={body.role}", client_ip(request))
    return {"token": token, "label": body.label, "role": body.role, "max_uses": body.max_uses}


@app.get("/api/auditlogs")
def audit_logs(limit: int = Query(100, ge=1, le=500), user: dict = Depends(require("admin")),
               conn: sqlite3.Connection = Depends(get_db)):
    return [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


# ---------- SPA ----------
app.mount("/static", StaticFiles(directory=str(config.BASE_DIR / "static")), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(config.BASE_DIR / "static" / "index.html")
