"""Security incident response, rapid containment, contamination tracking,
and anomaly alerts for Mahd (Self-Learning 003: OWASP LLM01 prompt
injection / memory poisoning + NIST SP 800-61 Rev.3 incident response).

Evidence is never deleted here: containment quarantines, contamination
marking flags claims/beliefs as suspect/under-review, and every action is
written to the audit log and the incident timeline.
"""
import json
import os
import secrets
import hashlib
from datetime import datetime, timezone, timedelta

INCIDENT_STATUSES = ["detected", "contained", "eradicated", "recovered", "lessons"]
SEVERITIES = {"low", "medium", "high", "critical"}


def now():
    return datetime.now(timezone.utc).isoformat()


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def ensure_schema(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL, description TEXT, severity TEXT DEFAULT 'medium',
      status TEXT DEFAULT 'detected', agent_id INTEGER, agent_name TEXT,
      experience_id INTEGER, created_by TEXT, created_at TEXT, updated_at TEXT,
      contained_at TEXT, eradicated_at TEXT, recovered_at TEXT, lessons TEXT);
    CREATE TABLE IF NOT EXISTS incident_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      incident_id INTEGER, actor TEXT, action TEXT, detail TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS security_signals(id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT, actor TEXT, detail TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS security_alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT, actor TEXT, severity TEXT DEFAULT 'medium', detail TEXT,
      created_at TEXT, acknowledged_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_signals_kind_actor_time
      ON security_signals(kind, actor, created_at);
    CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
    """)
    for table in ("claims", "beliefs"):
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        for col, ddl in (("trust_status", "TEXT DEFAULT 'trusted'"),
                         ("trust_reason", "TEXT"), ("trust_updated_at", "TEXT")):
            if col not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def _audit(conn, actor, action, detail=""):
    conn.execute("INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)",
                 (actor, action, detail, now()))


def _event(conn, kind, message, exp_id=None):
    conn.execute("INSERT INTO memory_events(kind,message,experience_id,created_at) VALUES(?,?,?,?)",
                 (kind, message, exp_id, now()))


# ---------- anomaly signals & alerts ----------
def record_signal(conn, kind, actor, detail="", threshold_env=None, default_threshold=5,
                  severity="medium", window_seconds=3600):
    """Record a security signal; raise a deduplicated alert at threshold."""
    ensure_schema(conn)
    ts = now()
    conn.execute("INSERT INTO security_signals(kind,actor,detail,created_at) VALUES(?,?,?,?)",
                 (kind, actor, detail, ts))
    threshold = int(os.getenv(threshold_env, str(default_threshold))) if threshold_env else default_threshold
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat()
    count = conn.execute(
        "SELECT COUNT(*) c FROM security_signals WHERE kind=? AND actor=? AND created_at>=?",
        (kind, actor, cutoff)).fetchone()["c"]
    alert_id = None
    if count >= threshold:
        recent = conn.execute(
            """SELECT id FROM security_alerts WHERE kind=? AND actor=? AND created_at>=?
               AND acknowledged_at IS NULL ORDER BY id DESC LIMIT 1""",
            (kind, actor, cutoff)).fetchone()
        if not recent:
            cur = conn.execute(
                "INSERT INTO security_alerts(kind,actor,severity,detail,created_at) VALUES(?,?,?,?,?)",
                (kind, actor, severity,
                 f"{count} إشارات {kind} من {actor} خلال ساعة. آخرها: {detail}", ts))
            alert_id = cur.lastrowid
            _audit(conn, "mahd", "security_alert", f"{kind}:{actor}:{count}")
            _event(conn, "security_alert",
                   f"تنبيه شذوذ: {count} إشارات {kind} من {actor} خلال ساعة.")
    conn.commit()
    return {"signal_count": count, "threshold": threshold, "alert_id": alert_id}


def check_quarantine_spike(conn, actor):
    ensure_schema(conn)
    threshold = int(os.getenv("MAHD_ALERT_QUARANTINE_PER_HOUR", "5"))
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    count = conn.execute(
        "SELECT COUNT(*) c FROM experiences WHERE status='quarantine' AND created_at>=?",
        (cutoff,)).fetchone()["c"]
    if count >= threshold:
        return record_signal(conn, "quarantine_spike", actor,
                             f"quarantined_last_hour={count}",
                             default_threshold=1, severity="high")
    return {"signal_count": count, "threshold": threshold, "alert_id": None}


# ---------- contamination tracking ----------
def contamination_impact(conn, experience_id):
    ensure_schema(conn)
    exp = conn.execute("SELECT * FROM experiences WHERE id=?", (experience_id,)).fetchone()
    if not exp:
        return None
    claims = conn.execute("SELECT * FROM claims WHERE experience_id=?", (experience_id,)).fetchall()
    belief_ids = set()
    for claim in claims:
        for b in conn.execute(
                "SELECT id FROM beliefs WHERE supporting_evidence LIKE ?",
                (f"%{claim['claim'][:80]}%",)).fetchall():
            belief_ids.add(b["id"])
    if exp["topic"]:
        for b in conn.execute("SELECT id FROM beliefs WHERE belief LIKE ?",
                              (f"%{exp['topic']}%",)).fetchall():
            belief_ids.add(b["id"])
    beliefs = []
    for bid in sorted(belief_ids):
        row = conn.execute("SELECT id,belief,status,trust_status,trust_reason FROM beliefs WHERE id=?",
                           (bid,)).fetchone()
        if row:
            beliefs.append(dict(row))
    return {"experience_id": experience_id, "experience_status": exp["status"],
            "topic": exp["topic"], "source_agent": exp["source_agent"],
            "claims": [dict(c) for c in claims], "beliefs": beliefs,
            "suspect_claims": sum(1 for c in claims if c["trust_status"] == "suspect"),
            "beliefs_under_review": sum(1 for b in beliefs if b["trust_status"] == "under_review")}


def mark_contamination(conn, experience_id, reason, actor="owner"):
    """Flag claims extracted from an experience and beliefs built on them.

    Nothing is deleted; claims become 'suspect', beliefs 'under_review'.
    Returns the impact report after marking.
    """
    ensure_schema(conn)
    impact = contamination_impact(conn, experience_id)
    if impact is None:
        return None
    ts = now()
    conn.execute(
        "UPDATE claims SET trust_status='suspect',trust_reason=?,trust_updated_at=? WHERE experience_id=?",
        (reason, ts, experience_id))
    for b in impact["beliefs"]:
        conn.execute(
            "UPDATE beliefs SET trust_status='under_review',trust_reason=?,trust_updated_at=? WHERE id=?",
            (reason, ts, b["id"]))
    _audit(conn, actor, "contamination_marked",
           f"experience={experience_id} claims={len(impact['claims'])} beliefs={len(impact['beliefs'])} reason={reason}")
    _event(conn, "contamination",
           f"علّمت ادعاءات التجربة {experience_id} كمشبوهة ومعتقداتها قيد المراجعة دون حذف أدلة.",
           experience_id)
    return contamination_impact(conn, experience_id)


def clear_contamination(conn, experience_id, actor="owner"):
    """Owner approval restores trust in the experience's claims.

    Beliefs stay under_review until separately re-examined, so a single
    approval cannot silently rehabilitate a belief built on tainted input.
    """
    ensure_schema(conn)
    conn.execute(
        "UPDATE claims SET trust_status='trusted',trust_reason=NULL,trust_updated_at=? WHERE experience_id=?",
        (now(), experience_id))
    _audit(conn, actor, "contamination_cleared", f"experience={experience_id}")


# ---------- incidents ----------
def create_incident(conn, title, description=None, severity="medium", agent_name=None,
                    experience_id=None, created_by="owner"):
    ensure_schema(conn)
    if severity not in SEVERITIES:
        severity = "medium"
    agent_id = None
    if agent_name:
        row = conn.execute("SELECT id FROM agents WHERE name=?", (agent_name,)).fetchone()
        agent_id = row["id"] if row else None
    ts = now()
    cur = conn.execute(
        """INSERT INTO incidents(title,description,severity,status,agent_id,agent_name,
           experience_id,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (title, description, severity, "detected", agent_id, agent_name,
         experience_id, created_by, ts, ts))
    incident_id = cur.lastrowid
    conn.execute("INSERT INTO incident_events(incident_id,actor,action,detail,created_at) VALUES(?,?,?,?,?)",
                 (incident_id, created_by, "detected", description or title, ts))
    _audit(conn, created_by, "incident_created", f"{incident_id}:{title}")
    _event(conn, "incident", f"سجلت حادثة أمنية: {title}", experience_id)
    return get_incident(conn, incident_id)


def get_incident(conn, incident_id):
    ensure_schema(conn)
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not row:
        return None
    events = conn.execute(
        "SELECT * FROM incident_events WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()
    return {**dict(row), "timeline": [dict(e) for e in events]}


def list_incidents(conn, status=None, limit=50):
    ensure_schema(conn)
    if status:
        rows = conn.execute("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ?",
                            (status, limit)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def update_incident(conn, incident_id, status=None, description=None, lessons=None, actor="owner"):
    """Forward-only lifecycle: detected→contained→eradicated→recovered→lessons."""
    ensure_schema(conn)
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not row:
        return None, "not_found"
    ts = now()
    if status is not None:
        if status not in INCIDENT_STATUSES:
            return None, "invalid_status"
        if INCIDENT_STATUSES.index(status) < INCIDENT_STATUSES.index(row["status"]):
            return None, "backward_transition"
        stamp_col = {"contained": "contained_at", "eradicated": "eradicated_at",
                     "recovered": "recovered_at"}.get(status)
        if stamp_col:
            conn.execute(f"UPDATE incidents SET status=?,{stamp_col}=?,updated_at=? WHERE id=?",
                         (status, ts, ts, incident_id))
        else:
            conn.execute("UPDATE incidents SET status=?,updated_at=? WHERE id=?",
                         (status, ts, incident_id))
        conn.execute("INSERT INTO incident_events(incident_id,actor,action,detail,created_at) VALUES(?,?,?,?,?)",
                     (incident_id, actor, status, description or "", ts))
    if description is not None:
        conn.execute("UPDATE incidents SET description=?,updated_at=? WHERE id=?",
                     (description, ts, incident_id))
    if lessons is not None:
        conn.execute("UPDATE incidents SET lessons=?,updated_at=? WHERE id=?",
                     (lessons, ts, incident_id))
        conn.execute("INSERT INTO incident_events(incident_id,actor,action,detail,created_at) VALUES(?,?,?,?,?)",
                     (incident_id, actor, "lessons_recorded", lessons[:500], ts))
    _audit(conn, actor, "incident_updated",
           f"{incident_id}:status={status or row['status']}")
    return get_incident(conn, incident_id), None


# ---------- rapid containment ----------
def contain_agent(conn, agent_name, reason, recent_limit=20, incident_id=None, actor="owner"):
    """One owner action: disable agent + revoke key + quarantine its recent
    accepted experiences, marking contamination, all audit-documented.
    Evidence (experiences/claims/beliefs) is preserved, never deleted.
    """
    ensure_schema(conn)
    agent = conn.execute("SELECT * FROM agents WHERE name=?", (agent_name,)).fetchone()
    if not agent:
        return None
    ts = now()
    conn.execute(
        "UPDATE agents SET active=0, key_revoked_at=?, key_hash=? WHERE id=?",
        (ts, _sha(secrets.token_urlsafe(32)), agent["id"]))
    recent = conn.execute(
        """SELECT id FROM experiences
           WHERE status='accepted' AND (agent_id=? OR source_agent=?)
           ORDER BY id DESC LIMIT ?""",
        (agent["id"], agent_name, recent_limit)).fetchall()
    quarantined, impacts = [], []
    for r in recent:
        conn.execute("UPDATE experiences SET status='quarantine' WHERE id=?", (r["id"],))
        quarantined.append(r["id"])
        impacts.append(mark_contamination(
            conn, r["id"], f"احتواء سريع للوكيل {agent_name}: {reason}", actor=actor))
    if incident_id is None:
        incident = create_incident(
            conn, f"احتواء سريع للوكيل {agent_name}", reason, severity="high",
            agent_name=agent_name, created_by=actor)
        incident_id = incident["id"]
    detail = (f"agent={agent_name} disabled+key_revoked "
              f"quarantined={quarantined} reason={reason}")
    conn.execute("INSERT INTO incident_events(incident_id,actor,action,detail,created_at) VALUES(?,?,?,?,?)",
                 (incident_id, actor, "rapid_containment", detail, ts))
    update_incident(conn, incident_id, status="contained", actor=actor)
    _audit(conn, actor, "rapid_containment", detail)
    _event(conn, "containment",
           f"احتواء سريع: عطّلت الوكيل {agent_name} وألغيت مفتاحه وحجرت {len(quarantined)} تجربة حديثة دون حذف أدلة.")
    record_signal(conn, "rapid_containment", agent_name, reason,
                  default_threshold=1, severity="high")
    return {"agent": agent_name, "disabled": True, "key_revoked": True,
            "quarantined_experience_ids": quarantined,
            "contamination": impacts, "incident": get_incident(conn, incident_id)}
