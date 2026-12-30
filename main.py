from contextlib import asynccontextmanager
import os, sqlite3, hashlib, re, secrets, time, json, shutil, threading, tempfile, uuid
from datetime import datetime, timezone, timedelta
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field

from core import exchange as exchange_engine
from core import reasoning as reasoning_engine
from core import adaptive_reasoning
from core import chatgpt_agent
from core import incidents as incident_engine
from core import owner_security
from core import backup_crypto
from core.security import screen_injection
from core.tools import registry as tool_registry

def db_path(): return os.getenv("DB_PATH", "mahd_memory.db")
def owner_key(): return os.getenv("MAHD_API_KEY", "")
DB_PATH = db_path(); OWNER_KEY = owner_key()

def validate_deployment_config():
    """Fail closed before serving a public deployment.

    Local development keeps the previous behaviour (owner routes answer
    503 when no owner key is configured). When MAHD_ENV=production (the
    Docker image sets it), the process refuses to start unless the owner
    key and the encrypted-backup key are strong, CORS is not a wildcard,
    configured origins are HTTPS, and a configured TOTP secret is valid
    base32. Error messages name variables only, never values.
    """
    if os.getenv("MAHD_ENV", "").strip().lower() not in ("production", "public"):
        return
    problems = []
    if len(owner_key()) < 32:
        problems.append("MAHD_API_KEY must be set to a random value of at least 32 characters")
    if len(os.getenv("MAHD_BACKUP_KEY", "")) < 32:
        problems.append("MAHD_BACKUP_KEY must be set to a random value of at least 32 characters "
                        "so backups are encrypted")
    origins = [o.strip() for o in os.getenv("MAHD_ALLOWED_ORIGINS", "").split(",") if o.strip()]
    if "*" in origins:
        problems.append("MAHD_ALLOWED_ORIGINS must not contain '*' in production")
    for origin in origins:
        if not (origin.startswith("https://") or origin.startswith("http://localhost")
                or origin.startswith("http://127.0.0.1")):
            problems.append("MAHD_ALLOWED_ORIGINS entries must be HTTPS origins")
            break
    secret = owner_security.totp_secret()
    if secret:
        try:
            if len(owner_security._decode_secret(secret)) < 16:
                problems.append("MAHD_OWNER_TOTP_SECRET is too short")
        except Exception:
            problems.append("MAHD_OWNER_TOTP_SECRET is not valid base32")
    if problems:
        raise RuntimeError("Refusing to start public deployment: " + "; ".join(problems))

@asynccontextmanager
async def _lifespan(_app):
    validate_deployment_config()
    _start_backup_scheduler()
    yield

# Interactive docs/OpenAPI are disabled: a public deployment must not
# advertise its full route map. The owner uses the documented API/README.
app = FastAPI(title="Mahd AI Core", version="2.4.0", lifespan=_lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
_origins = [o.strip() for o in os.getenv("MAHD_ALLOWED_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_credentials=False,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-API-Key", "X-Owner-TOTP"])
_rate = {}  # legacy handle for tests; limits now persist in rate_limit_events

_ALLOWED_METHODS = {"GET", "POST", "OPTIONS", "HEAD"}

_OWNER_PREFIXES = ("/api/state", "/api/agents", "/api/approve/", "/api/reject/",
                   "/api/beliefs/", "/api/reasoning/", "/api/tools", "/api/admin/")

def _is_owner_route(path):
    return path.startswith(_OWNER_PREFIXES)

def _owner_guard(request):
    """Central owner authentication for owner routes.

    - Accepts MAHD_API_KEY (current) or MAHD_API_KEY_NEXT (next) during
      key rotation; audits which slot was used, never the value.
    - Sensitive operations (owner POSTs) additionally require a valid
      X-Owner-TOTP code when MAHD_OWNER_TOTP_SECRET is configured.
    - Repeated failures lock owner routes temporarily (persistent in DB);
      agent routes are unaffected. Returns a JSONResponse on refusal,
      else None. When no owner key is configured at all, handlers keep
      returning 503 as before.
    """
    if not _is_owner_route(request.url.path):
        return None
    if not owner_security.owner_keys():
        return None
    if not request.headers.get("x-api-key"):
        # Reject unauthenticated owner-route requests (e.g. /api/state
        # without a key) before touching the database at all, so a
        # missing/unwritable DB can never turn a 403 into a 500.
        return JSONResponse(status_code=403, content={"detail": "Owner key required"})
    conn = db()
    try:
        remaining = owner_security.lock_remaining_seconds(conn)
        if remaining > 0:
            incident_engine.record_signal(
                conn, "owner_lockout_blocked", "unknown", request.url.path,
                default_threshold=1, severity="high")
            response = JSONResponse(status_code=429, content={
                "detail": "Owner operations temporarily locked after repeated "
                          "failed authentication", "retry_after_seconds": remaining})
            response.headers["Retry-After"] = str(remaining)
            return response
        slot = owner_security.match_owner_key(request.headers.get("x-api-key"))
        sensitive = request.method == "POST"
        if slot is None:
            supplied = request.headers.get("x-api-key")
            agent_row = None
            if supplied:
                agent_row = conn.execute(
                    "SELECT name FROM agents WHERE key_hash=? AND active=1 "
                    "AND key_revoked_at IS NULL", (sha(supplied),)).fetchone()
            if agent_row:
                # A valid agent/consultant key is authenticated but not owner:
                # deny without counting it as an owner-password guessing attempt.
                record_decision(conn, agent_row["name"],
                                f"{request.method} {request.url.path}",
                                request.url.path, "deny", "owner_only")
                log(conn, agent_row["name"], "authorization_denied",
                    f"owner_only:{request.method} {request.url.path}")
                conn.commit()
                return JSONResponse(status_code=403,
                                    content={"detail": "Owner key required"})
            record_decision(conn, "unknown",
                            f"{request.method} {request.url.path}",
                            request.url.path, "deny", "invalid_owner_key")
            failure = owner_security.register_owner_failure(
                conn, f"bad owner key on {request.method} {request.url.path}")
            incident_engine.record_signal(
                conn, "owner_auth_failure", "unknown", request.url.path,
                threshold_env="MAHD_ALERT_AUTH_FAILURES_PER_HOUR",
                default_threshold=5, severity="high")
            if failure["locked"]:
                response = JSONResponse(status_code=429, content={
                    "detail": "Owner operations temporarily locked after repeated "
                              "failed authentication",
                    "retry_after_seconds": failure["retry_after_seconds"]})
                response.headers["Retry-After"] = str(failure["retry_after_seconds"])
                return response
            return JSONResponse(status_code=403, content={"detail": "Owner key required"})
        if sensitive and owner_security.totp_secret():
            ok, reason = owner_security.verify_totp(
                conn, request.headers.get("x-owner-totp"))
            if not ok:
                failure = owner_security.register_owner_failure(
                    conn, f"TOTP {reason} on {request.method} {request.url.path} key_slot={slot}")
                incident_engine.record_signal(
                    conn, "owner_totp_failure", "owner", reason,
                    threshold_env="MAHD_ALERT_AUTH_FAILURES_PER_HOUR",
                    default_threshold=5, severity="high")
                status = 503 if reason == "totp_secret_misconfigured" else 401
                if failure["locked"]:
                    response = JSONResponse(status_code=429, content={
                        "detail": "Owner operations temporarily locked after repeated "
                                  "failed authentication",
                        "retry_after_seconds": failure["retry_after_seconds"]})
                    response.headers["Retry-After"] = str(failure["retry_after_seconds"])
                    return response
                return JSONResponse(status_code=status, content={
                    "detail": "Valid X-Owner-TOTP second factor required for this operation",
                    "reason": reason})
        record_decision(conn, "owner", f"{request.method} {request.url.path}",
                        request.url.path, "allow", "owner_key")
        owner_security.register_owner_success(conn)
        if sensitive or slot == "next":
            log(conn, "owner", "owner_auth",
                f"key_slot={slot} {request.method} {request.url.path}"
                + (" totp=ok" if sensitive and owner_security.totp_secret() else ""))
            conn.commit()
        return None
    finally:
        conn.close()

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if request.method not in _ALLOWED_METHODS:
        response = JSONResponse(status_code=405, content={"detail": "Method not allowed"})
    else:
        max_body = int(os.getenv("MAHD_MAX_BODY_BYTES", "65536"))
        length = request.headers.get("content-length")
        if length is not None:
            try:
                too_big = int(length) > max_body
            except ValueError:
                too_big = True
            if too_big:
                response = JSONResponse(status_code=413, content={"detail": "Request body too large"})
                return _security_headers(response)
        body = await request.body()
        if len(body) > max_body:
            response = JSONResponse(status_code=413, content={"detail": "Request body too large"})
            return _security_headers(response)
        guard = _owner_guard(request)
        if guard is not None:
            return _security_headers(guard)
        response = await call_next(request)
    return _security_headers(response, request.url.path)

def _security_headers(response, path=""):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if path == "/" or path.startswith("/static/")
        else "default-src 'none'; frame-ancestors 'none'")
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response

def now(): return datetime.now(timezone.utc).isoformat()
def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def db():
    path = db_path()
    # Ensure the parent directory exists (e.g. a fresh Railway Volume
    # mounted at /data, or DB_PATH=/data/sub/mahd.db): sqlite cannot
    # create missing directories and fails with "unable to open
    # database file". Plain filenames and :memory: need nothing.
    if path and path != ":memory:" and not path.startswith("file:"):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
    # Backup an existing DB once before applying additive migrations.
    if os.path.exists(path) and not getattr(db, "_backed_up", False):
        probe = sqlite3.connect(path)
        has_new = probe.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='exchange_tasks'").fetchone()
        probe.close()
        if not has_new:
            shutil.copyfile(path, path + ".bak-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"))
        db._backed_up = True
    conn = sqlite3.connect(path); conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS experiences(id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_agent TEXT, topic TEXT, lesson TEXT, confidence REAL, evidence TEXT,
      created_at TEXT, status TEXT DEFAULT 'accepted', content_hash TEXT, agent_id INTEGER);
    CREATE TABLE IF NOT EXISTS beliefs(id INTEGER PRIMARY KEY AUTOINCREMENT,
      belief TEXT, based_on INTEGER, created_at TEXT, confidence REAL DEFAULT 0.5,
      status TEXT DEFAULT 'active', version INTEGER DEFAULT 1, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS belief_versions(id INTEGER PRIMARY KEY AUTOINCREMENT,
      belief_id INTEGER, version INTEGER, belief TEXT, reason TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY AUTOINCREMENT,
      experience_id INTEGER, claim TEXT, kind TEXT DEFAULT 'unverified',
      confidence REAL, evidence TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS concepts(id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE, created_at TEXT, mentions INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS relations(id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_concept INTEGER, to_concept INTEGER, relation TEXT, experience_id INTEGER,
      created_at TEXT, UNIQUE(from_concept,to_concept,relation));
    CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE, key_hash TEXT, active INTEGER DEFAULT 1, created_at TEXT,
      submitted INTEGER DEFAULT 0, accepted INTEGER DEFAULT 0, rejected INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT, action TEXT, detail TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS memory_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT, message TEXT, experience_id INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS exchange_tasks(id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_actor TEXT, to_agent_name TEXT, question TEXT, context TEXT,
      status TEXT DEFAULT 'open', created_at TEXT);
    CREATE TABLE IF NOT EXISTS exchange_replies(id INTEGER PRIMARY KEY AUTOINCREMENT,
      task_id INTEGER, agent_id INTEGER, actor TEXT, answer TEXT, evidence TEXT,
      stance TEXT DEFAULT 'answer', content_hash TEXT UNIQUE, created_at TEXT);
    CREATE TABLE IF NOT EXISTS agent_permissions(agent_id INTEGER, permission TEXT,
      granted_by TEXT, created_at TEXT, PRIMARY KEY(agent_id, permission));
    CREATE TABLE IF NOT EXISTS reasoning_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT, experience_id INTEGER, question TEXT, status TEXT DEFAULT 'running',
      summary TEXT, limits_json TEXT, created_at TEXT, completed_at TEXT);
    CREATE TABLE IF NOT EXISTS reasoning_findings(id INTEGER PRIMARY KEY AUTOINCREMENT,
      run_id INTEGER, claim_id INTEGER, prior_claim_id INTEGER, classification TEXT,
      rationale TEXT, confidence REAL, created_at TEXT);
    CREATE TABLE IF NOT EXISTS tool_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,
      tool_name TEXT, actor TEXT, status TEXT, input_summary TEXT,
      output_summary TEXT, cost REAL DEFAULT 0, created_at TEXT);
    CREATE TABLE IF NOT EXISTS rate_limit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT, route TEXT, created_epoch REAL);
    CREATE INDEX IF NOT EXISTS idx_rate_actor_route_time
      ON rate_limit_events(actor, route, created_epoch);
    CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY AUTOINCREMENT,
      filename TEXT, sha256 TEXT, size_bytes INTEGER, integrity TEXT,
      created_by TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS authorization_decisions(
      id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, actor TEXT,
      action TEXT, resource TEXT, decision TEXT, reason TEXT,
      policy_version TEXT, created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_authz_actor_time
      ON authorization_decisions(actor, created_at);
    """)
    agent_cols = {r["name"] for r in conn.execute("PRAGMA table_info(agents)").fetchall()}
    for col, ddl in (("key_expires_at", "TEXT"), ("key_revoked_at", "TEXT"),
                     ("key_version", "INTEGER DEFAULT 1")):
        if col not in agent_cols:
            conn.execute(f"ALTER TABLE agents ADD COLUMN {col} {ddl}")
    # Additive belief columns (evidence for/against, sources, confidence reason)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(beliefs)").fetchall()}
    for col in ("supporting_evidence", "opposing_evidence", "sources", "confidence_reason"):
        if col not in cols:
            conn.execute(f"ALTER TABLE beliefs ADD COLUMN {col} TEXT")
    incident_engine.ensure_schema(conn)
    owner_security.ensure_schema(conn)
    conn.commit()
    return conn

def log(conn, actor, action, detail=""):
    conn.execute("INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)",
                 (actor, action, detail, now()))
def event(conn, kind, message, exp_id=None):
    conn.execute("INSERT INTO memory_events(kind,message,experience_id,created_at) VALUES(?,?,?,?)",
                 (kind, message, exp_id, now()))

POLICY_VERSION = "part11-v1"
AGENT_PERMISSIONS = {"feed", "ask", "own_tasks", "consultant", "query_memory"}
DEFAULT_AGENT_PERMISSIONS = ("feed", "ask", "own_tasks")

def record_decision(conn, actor, action, resource, decision, reason):
    """Authorization audit without secrets or private content (Part 11)."""
    request_id = uuid.uuid4().hex
    conn.execute(
        """INSERT INTO authorization_decisions
           (request_id,actor,action,resource,decision,reason,policy_version,created_at)
           VALUES(?,?,?,?,?,?,?,?)""",
        (request_id, actor, action, resource, decision, reason,
         POLICY_VERSION, now()))
    return request_id

def agent_permissions(conn, agent_id):
    return {r["permission"] for r in conn.execute(
        "SELECT permission FROM agent_permissions WHERE agent_id=?",
        (agent_id,)).fetchall()}

def validate_permissions(permissions):
    perms = list(dict.fromkeys(permissions or []))
    unknown = sorted(set(perms) - AGENT_PERMISSIONS)
    if unknown:
        raise HTTPException(status_code=422,
                            detail=f"Unknown permissions: {', '.join(unknown)}")
    if "consultant" in perms and set(perms) & {"feed", "own_tasks", "query_memory"}:
        raise HTTPException(
            status_code=422,
            detail="Consultant is read/discussion-only and cannot hold feed, own_tasks, or query_memory")
    return perms

def require_permission(conn, actor, agent, allowed, action, resource, write=False):
    """Server-side function authorization; identity/permissions never from body."""
    if actor == "owner" and agent is None:
        record_decision(conn, actor, action, resource, "allow", "owner")
        return {"owner"}
    perms = agent_permissions(conn, agent["id"]) if agent else set()
    if write and "consultant" in perms:
        record_decision(conn, actor, action, resource, "deny",
                        "consultant_read_only")
        log(conn, actor, "authorization_denied", f"{action}:{resource}:consultant_read_only")
        conn.commit()
        raise HTTPException(status_code=403,
                            detail="Consultant permission is read/discussion-only")
    if not perms.intersection(allowed):
        record_decision(conn, actor, action, resource, "deny",
                        "missing_permission:" + "|".join(allowed))
        log(conn, actor, "authorization_denied",
            f"{action}:{resource}:missing_permission")
        conn.commit()
        raise HTTPException(status_code=403,
                            detail="Missing required permission: " + " or ".join(allowed))
    record_decision(conn, actor, action, resource, "allow",
                    "permission:" + ",".join(sorted(perms.intersection(allowed))))
    return perms

def enforce_rate(conn, actor, route, env_name, default_limit, window_seconds=3600):
    """Persistent per-actor, per-route rate limit (survives restarts)."""
    limit = int(os.getenv(env_name, str(default_limit)))
    cutoff = time.time() - window_seconds
    conn.execute("DELETE FROM rate_limit_events WHERE created_epoch<?", (cutoff,))
    count = conn.execute(
        "SELECT COUNT(*) c FROM rate_limit_events WHERE actor=? AND route=? AND created_epoch>=?",
        (actor, route, cutoff)).fetchone()["c"]
    if count >= limit:
        incident_engine.record_signal(conn, "rate_limit_exceeded", actor, route,
            threshold_env="MAHD_ALERT_RATE_EXCEEDED_PER_HOUR", default_threshold=3,
            severity="medium")
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    conn.execute("INSERT INTO rate_limit_events(actor,route,created_epoch) VALUES(?,?,?)",
                 (actor, route, time.time()))
    conn.commit()  # release the write lock even if the request later fails

class Feed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_agent: str = Field(min_length=2, max_length=100)
    topic: str = Field(min_length=2, max_length=150)
    lesson: str = Field(min_length=5, max_length=2000)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str | None = None

class AgentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=100)
    ttl_days: int | None = Field(default=None, ge=1, le=3650)
    permissions: list[str] | None = None

class PermissionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permissions: list[str]

class RotateKeyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ttl_days: int | None = Field(default=None, ge=1, le=3650)

def key_expiry(ttl_days):
    if not ttl_days:
        return None
    return (datetime.now(timezone.utc) + timedelta(days=ttl_days)).isoformat()

def auth_agent(conn, key):
    """Owner key or per-agent key. Returns (actor, agent_row|None).

    Agent identity comes from the key itself, never from a name in the body.
    There is no open-dev mode.
    """
    slot = owner_security.match_owner_key(key)
    if slot:
        if slot == "next":
            log(conn, "owner", "owner_auth", "key_slot=next (agent route)")
            conn.commit()
        return ("owner", None)
    if key:
        row = conn.execute("SELECT * FROM agents WHERE key_hash=? AND active=1", (sha(key),)).fetchone()
        if row and not row["key_revoked_at"]:
            expires = row["key_expires_at"]
            if not expires or expires > now():
                return (row["name"], row)
    incident_engine.record_signal(conn, "auth_failure", "unknown",
        "invalid or missing API key",
        threshold_env="MAHD_ALERT_AUTH_FAILURES_PER_HOUR", default_threshold=5,
        severity="high")
    raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

def require_owner(key):
    # Defence in depth: the middleware guard already authenticated owner
    # routes (dual key + TOTP + lockout); handlers re-check the key slot.
    if not owner_security.owner_keys():
        raise HTTPException(status_code=503, detail="MAHD_API_KEY is not configured; owner operations are disabled")
    if not owner_security.match_owner_key(key):
        raise HTTPException(status_code=403, detail="Owner key required")

def extract(conn, exp_id, topic, lesson, confidence, evidence):
    # Claims: split lesson into sentences; kind stays unverified unless evidence given.
    sentences = [s.strip() for s in re.split(r"[.。!؟\n]+", lesson) if len(s.strip()) > 8][:5]
    for s in sentences:
        conn.execute("INSERT INTO claims(experience_id,claim,kind,confidence,evidence,created_at) VALUES(?,?,?,?,?,?)",
                     (exp_id, s, "supported" if evidence else "unverified", confidence, evidence, now()))
    # Concepts: topic + capitalized/quoted terms
    names = [topic.strip()] + re.findall(r"[«\"]([^«»\"]{2,40})[»\"]", lesson)
    ids = []
    for n in dict.fromkeys(names):
        conn.execute("INSERT INTO concepts(name,created_at) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET mentions=mentions+1", (n, now()))
        ids.append(conn.execute("SELECT id FROM concepts WHERE name=?", (n,)).fetchone()["id"])
    for other in ids[1:]:
        conn.execute("INSERT OR IGNORE INTO relations(from_concept,to_concept,relation,experience_id,created_at) VALUES(?,?,?,?,?)",
                     (ids[0], other, "يرتبط بـ", exp_id, now()))
    return len(sentences), len(ids)

def propose_beliefs(conn, ts):
    """Propose beliefs from linked, supported claims with checkable evidence.

    No counter-based beliefs: a topic needs >=3 supported claims from >=2
    distinct sources. The belief is 'proposed' until the owner approves it.
    Opposing evidence (contradicting findings) is recorded, never deleted.
    """
    groups = conn.execute(
        """SELECT e.topic, COUNT(*) n, COUNT(DISTINCT e.source_agent) sources
           FROM claims c JOIN experiences e ON e.id=c.experience_id
           WHERE c.kind='supported' AND e.status='accepted'
           GROUP BY e.topic HAVING n>=3 AND sources>=2""").fetchall()
    created = []
    for g in groups:
        belief = f"حول «{g['topic']}»: تتقاطع أدلة مدعومة من مصادر متعددة تستحق الاعتماد كمعتقد."
        if conn.execute("SELECT id FROM beliefs WHERE belief=?", (belief,)).fetchone():
            continue
        supporting = [dict(r) for r in conn.execute(
            """SELECT c.claim, c.evidence, e.source_agent FROM claims c
               JOIN experiences e ON e.id=c.experience_id
               WHERE c.kind='supported' AND e.topic=? LIMIT 10""", (g["topic"],)).fetchall()]
        opposing = [dict(r) for r in conn.execute(
            """SELECT f.classification, f.rationale FROM reasoning_findings f
               JOIN claims c ON c.id=f.claim_id JOIN experiences e ON e.id=c.experience_id
               WHERE e.topic=? AND f.classification IN ('CONTRADICTS','CORRECTS') LIMIT 10""",
            (g["topic"],)).fetchall()]
        sources = sorted({s["source_agent"] for s in supporting})
        confidence = min(0.95, 0.5 + 0.1 * len(sources) + 0.02 * g["n"] - 0.1 * len(opposing))
        reason = f"{g['n']} ادعاءات مدعومة من {len(sources)} مصادر، {len(opposing)} أدلة معارضة مسجلة"
        cur = conn.execute(
            """INSERT INTO beliefs(belief,based_on,created_at,updated_at,confidence,status,version,
               supporting_evidence,opposing_evidence,sources,confidence_reason)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (belief, g["n"], ts, ts, round(confidence, 3), "proposed", 1,
             json.dumps(supporting, ensure_ascii=False), json.dumps(opposing, ensure_ascii=False),
             json.dumps(sources, ensure_ascii=False), reason))
        conn.execute("INSERT INTO belief_versions(belief_id,version,belief,reason,created_at) VALUES(?,?,?,?,?)",
                     (cur.lastrowid, 1, belief, reason, ts))
        event(conn, "belief", "اقترح المحرك معتقدًا من ادعاءات مدعومة مترابطة، بانتظار اعتماد المالك.")
        created.append(cur.lastrowid)
    return created

@app.get("/", response_class=HTMLResponse)
def root():
    return (Path(__file__).parent / "static" / "index.html").read_text(encoding="utf-8")

@app.get("/static/app.js")
def static_app_js():
    return FileResponse(Path(__file__).parent / "static" / "app.js", media_type="text/javascript")

@app.get("/static/style.css")
def static_style_css():
    return FileResponse(Path(__file__).parent / "static" / "style.css", media_type="text/css")

@app.get("/api/health")
def health(): return {"status": "alive", "service": "Mahd AI Core", "version": "2.4.0"}

@app.get("/api/public/stats")
def public_stats():
    """Aggregate numbers only; no memory content leaves through here."""
    conn = db()  # creates parent dir + schema, so a fresh DB reads as zeros
    try:
        total = conn.execute("SELECT COUNT(*) c FROM experiences WHERE status='accepted'").fetchone()["c"]
        claims = conn.execute("SELECT COUNT(*) c FROM claims").fetchone()["c"]
        concepts = conn.execute("SELECT COUNT(*) c FROM concepts").fetchone()["c"]
        beliefs = conn.execute("SELECT COUNT(*) c FROM beliefs WHERE status='active'").fetchone()["c"]
    finally:
        conn.close()
    stage = ("وليد (Newborn)" if total < 5 else "فضولي (Curious)" if total < 20
             else "متعلّم (Learner)" if total < 50 else "واعٍ متنامٍ (Evolving)")
    return {"total_experiences": total, "stage": stage, "level": (total // 5) + 1,
            "claims_total": claims, "concepts_total": concepts, "beliefs_total": beliefs}

@app.get("/api/agents")
def list_agents(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    rows = conn.execute(
        "SELECT id,name,active,created_at,key_expires_at,key_revoked_at,key_version "
        "FROM agents ORDER BY id").fetchall()
    agents = []
    for row in rows:
        item = dict(row)
        item["permissions"] = sorted(agent_permissions(conn, row["id"]))
        agents.append(item)
    conn.close()
    return {"agents": agents}

@app.post("/api/agents")
def create_agent(item: AgentIn, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)
    permissions = validate_permissions(
        list(DEFAULT_AGENT_PERMISSIONS) if item.permissions is None else item.permissions)
    key = "mahd_" + secrets.token_urlsafe(24)
    expires = key_expiry(item.ttl_days)
    conn = db()
    try:
        cur = conn.execute("INSERT INTO agents(name,key_hash,created_at,key_expires_at) VALUES(?,?,?,?)",
                     (item.name, sha(key), now(), expires))
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Agent already exists")
    for permission in permissions:
        conn.execute(
            "INSERT INTO agent_permissions(agent_id,permission,granted_by,created_at) VALUES(?,?,?,?)",
            (cur.lastrowid, permission, "owner", now()))
    record_decision(conn, "owner", "create_agent", f"agent:{item.name}",
                    "allow", "permissions:" + ",".join(sorted(permissions)))
    log(conn, "owner", "create_agent", item.name); conn.commit(); conn.close()
    return {"agent": item.name, "api_key": key, "expires_at": expires,
            "permissions": sorted(permissions),
            "note": "احفظ المفتاح الآن، لن يظهر مرة أخرى"}

@app.post("/api/agents/{name}/permissions")
def set_agent_permissions(name: str, item: PermissionsIn,
                          x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)
    permissions = validate_permissions(item.permissions)
    conn = db()
    row = conn.execute("SELECT id FROM agents WHERE name=?", (name,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Agent not found")
    conn.execute("DELETE FROM agent_permissions WHERE agent_id=?", (row["id"],))
    for permission in permissions:
        conn.execute(
            "INSERT INTO agent_permissions(agent_id,permission,granted_by,created_at) VALUES(?,?,?,?)",
            (row["id"], permission, "owner", now()))
    record_decision(conn, "owner", "set_agent_permissions", f"agent:{name}",
                    "allow", "permissions:" + ",".join(sorted(permissions)))
    log(conn, "owner", "set_agent_permissions",
        f"{name}:{','.join(sorted(permissions))}")
    conn.commit(); conn.close()
    return {"agent": name, "permissions": sorted(permissions)}

@app.post("/api/agents/{name}/disable")
def disable_agent(name: str, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    conn.execute("UPDATE agents SET active=0 WHERE name=?", (name,))
    log(conn, "owner", "disable_agent", name); conn.commit(); conn.close()
    return {"disabled": name}

@app.post("/api/agents/{name}/rotate-key")
def rotate_agent_key(name: str, item: RotateKeyIn | None = None,
                     x_api_key: str | None = Header(default=None)):
    """Issue a fresh key; the previous key stops working immediately."""
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM agents WHERE name=?", (name,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Agent not found")
    key = "mahd_" + secrets.token_urlsafe(24)
    expires = key_expiry(item.ttl_days if item else None)
    conn.execute(
        """UPDATE agents SET key_hash=?, key_expires_at=?, key_revoked_at=NULL,
           active=1, key_version=COALESCE(key_version,1)+1 WHERE name=?""",
        (sha(key), expires, name))
    log(conn, "owner", "rotate_agent_key", name); conn.commit(); conn.close()
    return {"agent": name, "api_key": key, "expires_at": expires,
            "note": "المفتاح القديم أُلغي فورًا؛ احفظ الجديد الآن، لن يظهر مرة أخرى"}

@app.post("/api/agents/{name}/revoke-key")
def revoke_agent_key(name: str, x_api_key: str | None = Header(default=None)):
    """Revoke the agent's key immediately without deleting the agent."""
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM agents WHERE name=?", (name,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Agent not found")
    conn.execute("UPDATE agents SET key_revoked_at=?, key_hash=? WHERE name=?",
                 (now(), sha(secrets.token_urlsafe(32)), name))
    log(conn, "owner", "revoke_agent_key", name); conn.commit(); conn.close()
    return {"agent": name, "key_revoked": True}

@app.post("/api/feed")
def feed(item: Feed, x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    require_permission(conn, actor, agent, ("feed",), "feed", "experience:new",
                       write=True)
    enforce_rate(conn, actor, "POST /api/feed", "MAHD_RATE_FEED_PER_HOUR", 60)
    ts = now(); content_hash = sha(item.topic + "|" + item.lesson.strip().lower())
    dup = conn.execute("SELECT id FROM experiences WHERE content_hash=?", (content_hash,)).fetchone()
    screening = screen_injection(item.topic + " " + item.lesson)
    injection = screening["suspected"]
    # Agent feed is data for owner review, never direct core entry. Only an
    # owner feed can be accepted immediately (still subject to screening).
    status = ("duplicate" if dup else
              "quarantine" if (agent is not None or item.confidence < 0.35 or injection)
              else "accepted")
    cur = conn.execute(
        "INSERT INTO experiences(source_agent,topic,lesson,confidence,evidence,created_at,status,content_hash,agent_id) VALUES(?,?,?,?,?,?,?,?,?)",
        (actor, item.topic, item.lesson, item.confidence, item.evidence, ts, status,
         content_hash, agent["id"] if agent else None))
    exp_id = cur.lastrowid
    if agent:
        conn.execute("UPDATE agents SET submitted=submitted+1, accepted=accepted+?, rejected=rejected+? WHERE id=?",
                     (1 if status == "accepted" else 0, 1 if status == "duplicate" else 0, agent["id"]))
    event(conn, "receive", f"وصلتني تجربة جديدة تتعلق بـ{item.topic}.", exp_id)
    claims_n = concepts_n = 0
    if status == "accepted":
        claims_n, concepts_n = extract(conn, exp_id, item.topic, item.lesson, item.confidence, item.evidence)
        event(conn, "analyze", f"استخرجت {claims_n} ادعاءً و{concepts_n} مفهومًا من التجربة.", exp_id)
        propose_beliefs(conn, ts)
    elif status == "quarantine":
        event(conn, "quarantine", "وضعت تجربة في الحجر لمراجعة المالك.", exp_id)
        incident_engine.mark_contamination(conn, exp_id,
            "حجر عند الاستقبال: " + ("اشتباه حقن تعليمات" if injection else
             "تغذية وكيل بانتظار اعتماد المالك" if agent else "ثقة منخفضة"),
            actor=actor)
        incident_engine.check_quarantine_spike(conn, actor)
    elif status == "duplicate":
        event(conn, "duplicate", "اكتشفت تجربة مكررة ولم أحتسبها معرفة جديدة.", exp_id)
    log(conn, actor, "feed",
        f"{status}:{exp_id}" + (f":injection={','.join(screening['signals'])}" if injection else ""))
    conn.commit(); conn.close()
    msgs = {"accepted": "تم استيعاب التجربة في نواة مَهد",
            "quarantine": "دخلت التجربة الحجر وبانتظار اعتماد المالك",
            "duplicate": "تجربة مكررة، لم تُحتسب معرفة جديدة"}
    return {"accepted": status == "accepted", "status": status, "id": exp_id,
            "claims_extracted": claims_n, "concepts_extracted": concepts_n,
            "injection_suspected": injection,
            "message": msgs[status], "timestamp": ts}

@app.post("/api/approve/{exp_id}")
def approve(exp_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM experiences WHERE id=?", (exp_id,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Not found")
    if row["status"] != "quarantine":
        raise HTTPException(status_code=409, detail=f"Experience already {row['status']}; reprocessing is not allowed")
    conn.execute("UPDATE experiences SET status='accepted' WHERE id=?", (exp_id,))
    incident_engine.clear_contamination(conn, exp_id)
    if not conn.execute("SELECT id FROM claims WHERE experience_id=?", (exp_id,)).fetchone():
        extract(conn, exp_id, row["topic"], row["lesson"], row["confidence"], row["evidence"])
    event(conn, "approve", "اعتمد المالك تجربة من الحجر وأعدت معالجتها.", exp_id)
    propose_beliefs(conn, now()); log(conn, "owner", "approve", str(exp_id))
    conn.commit(); conn.close()
    return {"approved": True, "id": exp_id}

@app.post("/api/reject/{exp_id}")
def reject(exp_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT status FROM experiences WHERE id=?", (exp_id,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Not found")
    if row["status"] != "quarantine":
        raise HTTPException(status_code=409, detail=f"Experience already {row['status']}; only quarantined items can be rejected")
    conn.execute("UPDATE experiences SET status='rejected' WHERE id=?", (exp_id,))
    impact = incident_engine.mark_contamination(conn, exp_id, "رفض المالك التجربة المحجورة")
    log(conn, "owner", "reject", str(exp_id)); conn.commit(); conn.close()
    return {"rejected": True, "id": exp_id, "contamination": impact}

@app.get("/api/state")
def state(limit: int = Query(default=50, ge=1, le=500),
          x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)  # full memory view is owner-only
    conn = db()
    total = conn.execute("SELECT COUNT(*) c FROM experiences WHERE status='accepted'").fetchone()["c"]
    counts = {r["status"]: r["c"] for r in conn.execute(
        "SELECT status, COUNT(*) c FROM experiences GROUP BY status").fetchall()}
    rows = conn.execute("SELECT * FROM experiences WHERE status='accepted' ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    quarantine = conn.execute("SELECT * FROM experiences WHERE status='quarantine' ORDER BY id DESC").fetchall()
    beliefs = conn.execute("SELECT * FROM beliefs ORDER BY id DESC LIMIT 20").fetchall()
    concepts = conn.execute("SELECT * FROM concepts ORDER BY mentions DESC LIMIT 100").fetchall()
    relations = conn.execute("""SELECT r.*, a.name from_name, b.name to_name FROM relations r
        JOIN concepts a ON a.id=r.from_concept JOIN concepts b ON b.id=r.to_concept
        ORDER BY r.id DESC LIMIT 100""").fetchall()
    events = conn.execute("SELECT * FROM memory_events ORDER BY id DESC LIMIT 50").fetchall()
    claims_total = conn.execute("SELECT COUNT(*) c FROM claims").fetchone()["c"]
    conn.close()
    stage = ("وليد (Newborn)" if total < 5 else "فضولي (Curious)" if total < 20
             else "متعلّم (Learner)" if total < 50 else "واعٍ متنامٍ (Evolving)")
    return {"total_experiences": total, "stage": stage, "level": (total // 5) + 1,
            "counts": counts, "claims_total": claims_total,
            "experiences": [dict(r) for r in rows],
            "quarantine": [dict(r) for r in quarantine],
            "beliefs": [dict(r) for r in beliefs],
            "concepts": [dict(r) for r in concepts],
            "relations": [dict(r) for r in relations],
            "events": [dict(r) for r in events]}

# ---------- Cognitive & Exchange Engine v0.1 ----------
class ExchangeTaskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to_agent: str = Field(min_length=2, max_length=100)
    question: str = Field(min_length=3, max_length=2000)
    context: str | None = None

class ExchangeReplyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    answer: str = Field(min_length=2, max_length=4000)
    evidence: str | None = None
    stance: str = Field(default="answer", pattern="^(answer|objection|clarification_request)$")

class AskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=3, max_length=2000)

class ToolRunIn(BaseModel):
    query: str = Field(max_length=2000)

@app.post("/api/exchange/tasks")
def exchange_create(item: ExchangeTaskIn, x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    require_permission(conn, actor, agent, ("own_tasks",),
                       "exchange_create_task", "exchange_task:new", write=True)
    enforce_rate(conn, actor, "POST /api/exchange/tasks", "MAHD_RATE_EXCHANGE_TASKS_PER_HOUR", 30)
    # Agents may only address Mahd; Mahd/owner may address any agent.
    to = item.to_agent if actor == "owner" else "mahd"
    task_id = exchange_engine.create_task(conn, actor, to, item.question, item.context)
    log(conn, actor, "exchange_task", f"{task_id}->{to}"); conn.commit(); conn.close()
    return {"task_id": task_id, "to": to, "status": "open"}

@app.get("/api/exchange/tasks/inbox")
def exchange_inbox(x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    require_permission(conn, actor, agent, ("own_tasks",),
                       "exchange_inbox", "exchange_task:own")
    tasks = exchange_engine.inbox(conn, actor, actor == "owner")
    conn.commit(); conn.close()
    return {"actor": actor, "tasks": tasks}

@app.post("/api/exchange/tasks/{task_id}/reply")
def exchange_reply(task_id: int, item: ExchangeReplyIn, x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    require_permission(conn, actor, agent, ("own_tasks",),
                       "exchange_reply", f"exchange_task:{task_id}", write=True)
    enforce_rate(conn, actor, "POST /api/exchange/tasks/reply", "MAHD_RATE_EXCHANGE_REPLY_PER_HOUR", 60)
    result = exchange_engine.reply(conn, task_id, actor, agent["id"] if agent else None,
                                   item.answer, item.evidence, item.stance)
    if result["status"] == "not_found":
        record_decision(conn, actor, "exchange_reply", f"exchange_task:{task_id}",
                        "deny", "not_found"); conn.commit(); conn.close()
        raise HTTPException(status_code=404, detail="Task not found")
    if result["status"] == "forbidden":
        record_decision(conn, actor, "exchange_reply", f"exchange_task:{task_id}",
                        "deny", "object_not_owned")
        log(conn, actor, "authorization_denied",
            f"exchange_reply:exchange_task:{task_id}:object_not_owned")
        conn.commit(); conn.close()
        raise HTTPException(status_code=403, detail="Task is not addressed to you")
    log(conn, actor, "exchange_reply", f"{task_id}:{result['status']}")
    conn.commit(); conn.close()
    return result

@app.post("/api/exchange/ask")
def exchange_ask(item: AskIn, x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    require_permission(conn, actor, agent, ("ask", "consultant"),
                       "exchange_ask", "mahd:discussion")
    enforce_rate(conn, actor, "POST /api/exchange/ask", "MAHD_RATE_EXCHANGE_ASK_PER_HOUR", 60)
    result = exchange_engine.ask_mahd(conn, actor, agent["id"] if agent else None, item.question)
    log(conn, actor, "exchange_ask", f"disclosed={result['disclosed']}")
    conn.commit(); conn.close()
    return result

@app.post("/api/reasoning/analyze/{experience_id}")
def reasoning_analyze(experience_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    result = reasoning_engine.analyze_experience(conn, experience_id)
    if result is None: raise HTTPException(status_code=404, detail="Experience not found")
    log(conn, "owner", "reasoning_analyze", str(experience_id)); conn.commit(); conn.close()
    return result

@app.get("/api/reasoning/runs/{run_id}")
def reasoning_run(run_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    run = conn.execute("SELECT * FROM reasoning_runs WHERE id=?", (run_id,)).fetchone()
    if not run: raise HTTPException(status_code=404, detail="Run not found")
    findings = conn.execute("SELECT * FROM reasoning_findings WHERE run_id=?", (run_id,)).fetchall()
    conn.close()
    return {"run": dict(run), "findings": [dict(f) for f in findings]}

@app.post("/api/reasoning/adaptive")
def reasoning_adaptive(item: AskIn, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    result = adaptive_reasoning.run_adaptive(conn, item.question)
    log(conn, "owner", "reasoning_adaptive", str(result["run_id"])); conn.commit(); conn.close()
    return result

class ChatGPTConsultIn(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    reason: str = Field(default="owner-requested consultation", max_length=500)

@app.post("/api/agents/chatgpt/consult")
def chatgpt_consult(item: ChatGPTConsultIn, x_api_key: str | None = Header(default=None)):
    """Owner-triggered consultation; answer is quarantined, never adopted."""
    require_owner(x_api_key); conn = db()
    enforce_rate(conn, "owner", "POST /api/agents/chatgpt/consult",
                 "MAHD_RATE_CHATGPT_CONSULT_PER_HOUR", 30)
    result = chatgpt_agent.consult_chatgpt(conn, item.question, item.reason,
                                           actor="owner")
    log(conn, "owner", "chatgpt_consult", f"{result['task_id']}:{result['status']}")
    conn.commit(); conn.close()
    return result

@app.get("/api/tools")
def tools_list(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)
    return {"tools": tool_registry.list_tools()}

@app.post("/api/tools/{name}/run")
def tools_run(name: str, item: ToolRunIn, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    enforce_rate(conn, "owner", "POST /api/tools/run", "MAHD_RATE_TOOLS_PER_HOUR", 120)
    result = tool_registry.run_tool(conn, name, item.query, actor="owner")
    log(conn, "owner", "tool_run", f"{name}:{result['status']}"); conn.commit(); conn.close()
    return result

@app.post("/api/beliefs/{belief_id}/approve")
def belief_approve(belief_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM beliefs WHERE id=?", (belief_id,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Belief not found")
    if row["status"] != "proposed":
        raise HTTPException(status_code=409, detail=f"Belief already {row['status']}")
    if row["trust_status"] == "under_review":
        raise HTTPException(status_code=409, detail="Belief is under contamination review; re-examine its evidence first")
    conn.execute("UPDATE beliefs SET status='active',updated_at=? WHERE id=?", (now(), belief_id))
    conn.execute("INSERT INTO belief_versions(belief_id,version,belief,reason,created_at) VALUES(?,?,?,?,?)",
                 (belief_id, row["version"] + 1, row["belief"], "اعتماد المالك النهائي", now()))
    conn.execute("UPDATE beliefs SET version=version+1 WHERE id=?", (belief_id,))
    log(conn, "owner", "belief_approve", str(belief_id)); conn.commit(); conn.close()
    return {"approved": True, "id": belief_id, "status": "active"}

class BeliefReexamineIn(BaseModel):
    decision: str = Field(pattern="^(reapprove|reject)$")
    evidence: str = Field(min_length=5, max_length=4000)

@app.get("/api/admin/beliefs/under-review")
def beliefs_under_review(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    rows = conn.execute(
        "SELECT * FROM beliefs WHERE trust_status='under_review' ORDER BY id DESC").fetchall()
    conn.close()
    return {"beliefs": [dict(r) for r in rows]}

@app.post("/api/beliefs/{belief_id}/reexamine")
def belief_reexamine(belief_id: int, item: BeliefReexamineIn,
                     x_api_key: str | None = Header(default=None)):
    """Re-examine a belief flagged under_review by contamination tracking.

    The owner either re-approves it (trust restored) or rejects it
    (status='rejected', never deleted), in both cases with recorded
    evidence, a new belief version, audit log and memory event.
    """
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM beliefs WHERE id=?", (belief_id,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Belief not found")
    if row["trust_status"] != "under_review":
        raise HTTPException(status_code=409,
                            detail=f"Belief trust_status is {row['trust_status']}, not under_review")
    ts = now()
    if item.decision == "reapprove":
        new_status = row["status"] if row["status"] in ("proposed", "active") else "proposed"
        conn.execute(
            """UPDATE beliefs SET trust_status='trusted', trust_reason=?, trust_updated_at=?,
               status=?, updated_at=?, version=version+1 WHERE id=?""",
            (f"أعيد فحصه واعتُمد بأدلة: {item.evidence[:500]}", ts, new_status, ts, belief_id))
        reason = f"إعادة فحص بعد اشتباه تلويث: اعتماد مجدد. الأدلة: {item.evidence}"
        event(conn, "belief", "أعاد المالك فحص معتقد قيد المراجعة واعتمده مجددًا بأدلة مسجلة.")
    else:
        new_status = "rejected"
        conn.execute(
            """UPDATE beliefs SET trust_status='untrusted', trust_reason=?, trust_updated_at=?,
               status='rejected', updated_at=?, version=version+1 WHERE id=?""",
            (f"رُفض بعد إعادة فحص: {item.evidence[:500]}", ts, ts, belief_id))
        reason = f"إعادة فحص بعد اشتباه تلويث: رفض. الأدلة: {item.evidence}"
        event(conn, "belief", "أعاد المالك فحص معتقد قيد المراجعة ورفضه بأدلة مسجلة، دون حذف تاريخه.")
    conn.execute("INSERT INTO belief_versions(belief_id,version,belief,reason,created_at) VALUES(?,?,?,?,?)",
                 (belief_id, row["version"] + 1, row["belief"], reason, ts))
    log(conn, "owner", f"belief_reexamine_{item.decision}",
        f"{belief_id} evidence={item.evidence[:500]}")
    conn.commit()
    updated = conn.execute("SELECT * FROM beliefs WHERE id=?", (belief_id,)).fetchone()
    conn.close()
    return {"id": belief_id, "decision": item.decision,
            "status": updated["status"], "trust_status": updated["trust_status"],
            "version": updated["version"]}

# ---------- Owner backups (SQLite online backup + integrity verify) ----------
def _backup_dir():
    configured = os.getenv("MAHD_BACKUP_DIR")
    if configured:
        return configured
    return os.path.join(os.path.dirname(os.path.abspath(db_path())), "backups")

def _verify_backup_file(path):
    probe = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        integrity = probe.execute("PRAGMA integrity_check").fetchone()[0]
        tables = [r[0] for r in probe.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
        counts = {}
        for table in ("experiences", "claims", "concepts", "beliefs", "agents"):
            if table in tables:
                counts[table] = probe.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        probe.close()
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return {"integrity": integrity, "tables": tables, "counts": counts,
            "sha256": digest.hexdigest(), "size_bytes": os.path.getsize(path)}

def _create_backup(conn, created_by="owner"):
    """Consistent online backup; encrypted when MAHD_BACKUP_KEY is set.

    Plaintext integrity is verified before encryption, and the recorded
    sha256 is of the file actually stored (ciphertext when encrypted),
    with plaintext_sha256 kept alongside for restore verification.
    """
    backup_dir = _backup_dir()
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
    tmp_path = os.path.join(backup_dir, f".mahd-backup-{stamp}.tmp.db")
    dest = sqlite3.connect(tmp_path)
    try:
        conn.backup(dest)
    finally:
        dest.close()
    try:
        info = _verify_backup_file(tmp_path)
        if info["integrity"] != "ok":
            raise HTTPException(status_code=500, detail="Backup integrity check failed")
        key = backup_crypto.backup_key()
        if key:
            with open(tmp_path, "rb") as fh:
                plaintext = fh.read()
            blob = backup_crypto.encrypt_backup(plaintext, key)
            filename = f"mahd-backup-{stamp}.db.enc"
            with open(os.path.join(backup_dir, filename), "wb") as fh:
                fh.write(blob)
            stored_sha = hashlib.sha256(blob).hexdigest()
            size = len(blob)
            encrypted = 1
        else:
            filename = f"mahd-backup-{stamp}.db"
            os.replace(tmp_path, os.path.join(backup_dir, filename))
            stored_sha = info["sha256"]
            size = info["size_bytes"]
            encrypted = 0
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    conn.execute(
        """INSERT INTO backups(filename,sha256,size_bytes,integrity,created_by,created_at,
           encrypted,plaintext_sha256) VALUES(?,?,?,?,?,?,?,?)""",
        (filename, stored_sha, size, info["integrity"], created_by, now(),
         encrypted, info["sha256"]))
    log(conn, created_by, "backup", f"{filename} encrypted={bool(encrypted)}")
    conn.commit()
    return {"filename": filename, "encrypted": bool(encrypted),
            "sha256": stored_sha, "plaintext_sha256": info["sha256"],
            "size_bytes": size, "integrity": info["integrity"],
            "tables": info["tables"], "counts": info["counts"]}

@app.get("/api/admin/authorization-decisions")
def admin_authorization_decisions(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    rows = conn.execute(
        "SELECT request_id,actor,action,resource,decision,reason,policy_version,created_at "
        "FROM authorization_decisions ORDER BY id DESC LIMIT 100").fetchall()
    conn.close()
    return {"decisions": [dict(r) for r in rows]}

@app.post("/api/admin/backup")
def admin_backup(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)
    conn = db()
    try:
        return _create_backup(conn)
    finally:
        conn.close()

@app.get("/api/admin/backups")
def admin_backups(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    rows = conn.execute("SELECT filename,sha256,size_bytes,integrity,created_at,encrypted,plaintext_sha256 FROM backups ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    return {"backups": [dict(r) for r in rows]}

class BackupVerifyIn(BaseModel):
    filename: str = Field(min_length=1, max_length=200)

def _load_backup_plaintext(filename):
    """Read a backup file, decrypting if needed; returns plaintext bytes."""
    safe = os.path.basename(filename)  # never allow path traversal
    path = os.path.join(_backup_dir(), safe)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Backup not found")
    with open(path, "rb") as fh:
        blob = fh.read()
    if backup_crypto.is_encrypted_name(safe):
        try:
            return safe, backup_crypto.decrypt_backup(blob, backup_crypto.backup_key())
        except backup_crypto.BackupCryptoError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
    return safe, blob

def _verify_plaintext(plaintext):
    fd, tmp_path = tempfile.mkstemp(suffix=".db")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(plaintext)
        return _verify_backup_file(tmp_path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

@app.post("/api/admin/backup/verify")
def admin_backup_verify(item: BackupVerifyIn, x_api_key: str | None = Header(default=None)):
    """Verify stored file: decrypt (if encrypted) + SQLite integrity."""
    require_owner(x_api_key)
    filename, plaintext = _load_backup_plaintext(item.filename)
    info = _verify_plaintext(plaintext)
    return {"filename": filename, "encrypted": backup_crypto.is_encrypted_name(filename),
            "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), **info}

@app.post("/api/admin/backup/restore-test")
def admin_backup_restore_test(item: BackupVerifyIn, x_api_key: str | None = Header(default=None)):
    """Isolated functional restore exercise; live DB is never touched."""
    require_owner(x_api_key)
    started = time.time()
    filename, plaintext = _load_backup_plaintext(item.filename)
    info = _verify_plaintext(plaintext)
    fd, tmp_path = tempfile.mkstemp(suffix=".db")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(plaintext)
        conn = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            found = conn.execute(
                "SELECT id,topic,source_agent,status FROM experiences "
                "WHERE topic LIKE ? ORDER BY id LIMIT 5", ("%اختبار بقاء%",)).fetchall()
            total = conn.execute(
                "SELECT COUNT(*) c FROM experiences WHERE status='accepted'").fetchone()["c"]
        finally:
            conn.close()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    return {"filename": filename, "isolated": True, "live_db_touched": False,
            "integrity": info["integrity"], "counts": info["counts"],
            "accepted_experiences": total,
            "search_found": [dict(r) for r in found],
            "elapsed_ms": round((time.time() - started) * 1000)}

@app.post("/api/admin/backup/restore")
def admin_backup_restore(item: BackupVerifyIn, x_api_key: str | None = Header(default=None)):
    """Restore a verified backup into the live DB.

    A safety backup of the current state is taken first; the candidate is
    decrypted and integrity-checked before anything is overwritten.
    """
    require_owner(x_api_key)
    filename, plaintext = _load_backup_plaintext(item.filename)
    info = _verify_plaintext(plaintext)
    if info["integrity"] != "ok":
        raise HTTPException(status_code=422, detail="Backup integrity check failed; restore refused")
    conn = db()
    try:
        safety = _create_backup(conn, created_by="owner-pre-restore")
        fd, tmp_path = tempfile.mkstemp(suffix=".db")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(plaintext)
            source = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True)
            try:
                source.backup(conn)
            finally:
                source.close()
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        owner_security.ensure_schema(conn)
        log(conn, "owner", "backup_restore",
            f"restored={filename} safety_backup={safety['filename']}")
        event(conn, "restore", f"استعاد المالك نسخة احتياطية {filename} بعد نسخة أمان من الحالة السابقة.")
        conn.commit()
    finally:
        conn.close()
    return {"restored": filename, "safety_backup": safety["filename"],
            "integrity": info["integrity"], "counts": info["counts"]}

# Optional internal backup schedule: MAHD_BACKUP_INTERVAL_HOURS>0.
_backup_thread = None

def _backup_interval_hours():
    try:
        return float(os.getenv("MAHD_BACKUP_INTERVAL_HOURS", "0"))
    except ValueError:
        return 0.0

def run_scheduled_backup_once():
    conn = db()
    try:
        return _create_backup(conn, created_by="mahd-scheduler")
    finally:
        conn.close()

def _backup_scheduler_loop(interval_hours):
    while True:
        time.sleep(interval_hours * 3600)
        try:
            run_scheduled_backup_once()
        except Exception:
            pass  # next interval retries; failures surface via missing backups

def _start_backup_scheduler():
    global _backup_thread
    interval = _backup_interval_hours()
    if interval > 0 and _backup_thread is None:
        _backup_thread = threading.Thread(
            target=_backup_scheduler_loop, args=(interval,), daemon=True,
            name="mahd-backup-scheduler")
        _backup_thread.start()

@app.get("/api/admin/backup/schedule")
def admin_backup_schedule(x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    last = conn.execute(
        "SELECT filename,created_at,encrypted FROM backups ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    interval = _backup_interval_hours()
    return {"enabled": interval > 0, "interval_hours": interval,
            "encrypted": bool(backup_crypto.backup_key()),
            "last_backup": dict(last) if last else None,
            "note": "الجدولة داخلية لنسخة واحدة من الخدمة؛ النسخ خارج الخادم ما زال مطلوبًا"}

# ---------- Incident response & contamination (Self-Learning 003) ----------
class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    agent_name: str | None = Field(default=None, max_length=100)
    experience_id: int | None = None

class IncidentUpdateIn(BaseModel):
    status: str | None = Field(default=None, pattern="^(detected|contained|eradicated|recovered|lessons)$")
    description: str | None = Field(default=None, max_length=4000)
    lessons: str | None = Field(default=None, max_length=4000)

class ContainIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)
    recent_limit: int = Field(default=20, ge=1, le=200)
    incident_id: int | None = None

@app.post("/api/admin/incidents")
def admin_incident_create(item: IncidentIn, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    incident = incident_engine.create_incident(
        conn, item.title, item.description, item.severity,
        item.agent_name, item.experience_id)
    conn.commit(); conn.close()
    return {"incident": incident}

@app.get("/api/admin/incidents")
def admin_incident_list(status: str | None = Query(default=None),
                        limit: int = Query(default=50, ge=1, le=200),
                        x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    incidents = incident_engine.list_incidents(conn, status, limit)
    conn.close()
    return {"incidents": incidents}

@app.get("/api/admin/incidents/{incident_id}")
def admin_incident_get(incident_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    incident = incident_engine.get_incident(conn, incident_id)
    conn.close()
    if not incident: raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident": incident}

@app.post("/api/admin/incidents/{incident_id}/update")
def admin_incident_update(incident_id: int, item: IncidentUpdateIn,
                          x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    incident, error = incident_engine.update_incident(
        conn, incident_id, item.status, item.description, item.lessons)
    if error == "not_found": raise HTTPException(status_code=404, detail="Incident not found")
    if error: raise HTTPException(status_code=409, detail=f"Incident transition rejected: {error}")
    conn.commit(); conn.close()
    return {"incident": incident}

@app.post("/api/admin/agents/{name}/contain")
def admin_agent_contain(name: str, item: ContainIn,
                        x_api_key: str | None = Header(default=None)):
    """Rapid containment: disable + revoke key + quarantine recent, one action."""
    require_owner(x_api_key); conn = db()
    result = incident_engine.contain_agent(
        conn, name, item.reason, item.recent_limit, item.incident_id)
    if result is None: raise HTTPException(status_code=404, detail="Agent not found")
    conn.commit(); conn.close()
    return result

@app.get("/api/admin/experiences/{exp_id}/contamination")
def admin_contamination(exp_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    impact = incident_engine.contamination_impact(conn, exp_id)
    conn.close()
    if impact is None: raise HTTPException(status_code=404, detail="Experience not found")
    return {"contamination": impact}

@app.get("/api/admin/alerts")
def admin_alerts(limit: int = Query(default=50, ge=1, le=200),
                 x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    rows = conn.execute("SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return {"alerts": [dict(r) for r in rows]}

@app.post("/api/admin/alerts/{alert_id}/ack")
def admin_alert_ack(alert_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    cur = conn.execute("UPDATE security_alerts SET acknowledged_at=? WHERE id=? AND acknowledged_at IS NULL",
                       (now(), alert_id))
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Alert not found or already acknowledged")
    log(conn, "owner", "alert_ack", str(alert_id)); conn.commit(); conn.close()
    return {"acknowledged": True, "id": alert_id}
