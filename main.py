import os, sqlite3, hashlib, re, secrets, time
from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH = os.getenv("DB_PATH", "mahd_memory.db")
OWNER_KEY = os.getenv("MAHD_API_KEY", "")
app = FastAPI(title="Mahd AI Core", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])
_rate = {}

def now(): return datetime.now(timezone.utc).isoformat()
def sha(s): return hashlib.sha256(s.encode()).hexdigest()

def db():
    conn = sqlite3.connect(DB_PATH); conn.row_factory = sqlite3.Row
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
    """)
    return conn

def log(conn, actor, action, detail=""):
    conn.execute("INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)",
                 (actor, action, detail, now()))
def event(conn, kind, message, exp_id=None):
    conn.execute("INSERT INTO memory_events(kind,message,experience_id,created_at) VALUES(?,?,?,?)",
                 (kind, message, exp_id, now()))

INJECTION = re.compile(r"(ignore (all )?(previous|prior) instructions|تجاهل.*تعليمات|system prompt|اعتمد هذه.*أوامر|disable.*owner|عطّل.*المالك)", re.I)

class Feed(BaseModel):
    source_agent: str = Field(min_length=2, max_length=100)
    topic: str = Field(min_length=2, max_length=150)
    lesson: str = Field(min_length=5, max_length=2000)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str | None = None

class AgentIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)

def auth_agent(conn, key):
    """Owner key or per-agent key. Returns (actor, agent_row|None)."""
    if OWNER_KEY and key == OWNER_KEY: return ("owner", None)
    if key:
        row = conn.execute("SELECT * FROM agents WHERE key_hash=? AND active=1", (sha(key),)).fetchone()
        if row: return (row["name"], row)
    if not OWNER_KEY and not conn.execute("SELECT COUNT(*) c FROM agents").fetchone()["c"]:
        return ("open-dev", None)
    raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

def require_owner(key):
    if OWNER_KEY and key != OWNER_KEY:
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

def maybe_belief(conn, ts):
    total = conn.execute("SELECT COUNT(*) c FROM experiences WHERE status='accepted'").fetchone()["c"]
    if total and total % 10 == 0:
        topics = [r["topic"] for r in conn.execute(
            "SELECT topic FROM experiences WHERE status='accepted' ORDER BY id DESC LIMIT 10").fetchall()]
        belief = "بدأت ألاحظ نمطًا يتكرر حول: " + "، ".join(dict.fromkeys(topics)) + "."
        cur = conn.execute("INSERT INTO beliefs(belief,based_on,created_at,updated_at) VALUES(?,?,?,?)",
                           (belief, total, ts, ts))
        conn.execute("INSERT INTO belief_versions(belief_id,version,belief,reason,created_at) VALUES(?,?,?,?,?)",
                     (cur.lastrowid, 1, belief, "تكوّن من 10 تجارب معتمدة", ts))
        event(conn, "belief", "تكوّن معتقد جديد من تجارب مترابطة.")

@app.get("/")
def root(): return {"status": "alive", "service": "Mahd AI Core", "version": "2.0.0"}

@app.post("/api/agents")
def create_agent(item: AgentIn, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key)
    key = "mahd_" + secrets.token_urlsafe(24)
    conn = db()
    try:
        conn.execute("INSERT INTO agents(name,key_hash,created_at) VALUES(?,?,?)", (item.name, sha(key), now()))
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Agent already exists")
    log(conn, "owner", "create_agent", item.name); conn.commit(); conn.close()
    return {"agent": item.name, "api_key": key, "note": "احفظ المفتاح الآن، لن يظهر مرة أخرى"}

@app.post("/api/agents/{name}/disable")
def disable_agent(name: str, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    conn.execute("UPDATE agents SET active=0 WHERE name=?", (name,))
    log(conn, "owner", "disable_agent", name); conn.commit(); conn.close()
    return {"disabled": name}

@app.post("/api/feed")
def feed(item: Feed, x_api_key: str | None = Header(default=None)):
    conn = db(); actor, agent = auth_agent(conn, x_api_key)
    # rate limit: 60/hour per actor
    bucket = _rate.setdefault(actor, [])
    bucket[:] = [t for t in bucket if time.time() - t < 3600]
    if len(bucket) >= 60: raise HTTPException(status_code=429, detail="Rate limit exceeded")
    bucket.append(time.time())
    ts = now(); content_hash = sha(item.topic + "|" + item.lesson.strip().lower())
    dup = conn.execute("SELECT id FROM experiences WHERE content_hash=?", (content_hash,)).fetchone()
    injection = bool(INJECTION.search(item.lesson))
    status = "duplicate" if dup else "quarantine" if (item.confidence < 0.35 or injection) else "accepted"
    cur = conn.execute(
        "INSERT INTO experiences(source_agent,topic,lesson,confidence,evidence,created_at,status,content_hash,agent_id) VALUES(?,?,?,?,?,?,?,?,?)",
        (item.source_agent, item.topic, item.lesson, item.confidence, item.evidence, ts, status,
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
        maybe_belief(conn, ts)
    elif status == "quarantine":
        event(conn, "quarantine", "وضعت تجربة في الحجر لمراجعة المالك.", exp_id)
    elif status == "duplicate":
        event(conn, "duplicate", "اكتشفت تجربة مكررة ولم أحتسبها معرفة جديدة.", exp_id)
    log(conn, actor, "feed", f"{status}:{exp_id}"); conn.commit(); conn.close()
    msgs = {"accepted": "تم استيعاب التجربة في نواة مَهد",
            "quarantine": "دخلت التجربة الحجر وبانتظار اعتماد المالك",
            "duplicate": "تجربة مكررة، لم تُحتسب معرفة جديدة"}
    return {"accepted": status == "accepted", "status": status, "id": exp_id,
            "claims_extracted": claims_n, "concepts_extracted": concepts_n,
            "message": msgs[status], "timestamp": ts}

@app.post("/api/approve/{exp_id}")
def approve(exp_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    row = conn.execute("SELECT * FROM experiences WHERE id=?", (exp_id,)).fetchone()
    if not row: raise HTTPException(status_code=404, detail="Not found")
    conn.execute("UPDATE experiences SET status='accepted' WHERE id=?", (exp_id,))
    extract(conn, exp_id, row["topic"], row["lesson"], row["confidence"], row["evidence"])
    event(conn, "approve", "اعتمد المالك تجربة من الحجر وأعدت معالجتها.", exp_id)
    maybe_belief(conn, now()); log(conn, "owner", "approve", str(exp_id))
    conn.commit(); conn.close()
    return {"approved": True, "id": exp_id}

@app.post("/api/reject/{exp_id}")
def reject(exp_id: int, x_api_key: str | None = Header(default=None)):
    require_owner(x_api_key); conn = db()
    conn.execute("UPDATE experiences SET status='rejected' WHERE id=?", (exp_id,))
    log(conn, "owner", "reject", str(exp_id)); conn.commit(); conn.close()
    return {"rejected": True, "id": exp_id}

@app.get("/api/state")
def state(limit: int = Query(default=50, ge=1, le=500)):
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
