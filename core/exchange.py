"""Knowledge exchange protocol between Mahd and external agents.

Agents never see each other's tasks or Mahd's internal memory. A reply is
recorded with its agent, source and time, deduplicated by content hash, and
filed as a quarantined experience for owner review (trust filter).
"""
import hashlib
from datetime import datetime, timezone

from .memory import search_claims
from .security import screen_injection


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def create_task(conn, from_actor, to_agent_name, question, context=None):
    cur = conn.execute(
        """INSERT INTO exchange_tasks(from_actor,to_agent_name,question,context,status,created_at)
           VALUES(?,?,?,?,?,?)""",
        (from_actor, to_agent_name, question, context, "open", now()))
    return cur.lastrowid


def inbox(conn, actor, is_owner):
    if is_owner:
        rows = conn.execute(
            "SELECT * FROM exchange_tasks WHERE to_agent_name='mahd' OR status='open' ORDER BY id DESC LIMIT 100").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM exchange_tasks WHERE to_agent_name=? ORDER BY id DESC LIMIT 100",
            (actor,)).fetchall()
    return [dict(r) for r in rows]


def reply(conn, task_id, actor, agent_id, answer, evidence=None, stance="answer"):
    """Returns dict with status: recorded / duplicate / forbidden / not_found."""
    task = conn.execute("SELECT * FROM exchange_tasks WHERE id=?", (task_id,)).fetchone()
    if not task:
        return {"status": "not_found"}
    if actor != "owner" and task["to_agent_name"] != actor:
        return {"status": "forbidden"}
    content_hash = sha(f"{task_id}|{actor}|{answer.strip().lower()}")
    if conn.execute("SELECT id FROM exchange_replies WHERE content_hash=?", (content_hash,)).fetchone():
        return {"status": "duplicate"}
    cur = conn.execute(
        """INSERT INTO exchange_replies(task_id,agent_id,actor,answer,evidence,stance,content_hash,created_at)
           VALUES(?,?,?,?,?,?,?,?)""",
        (task_id, agent_id, actor, answer, evidence, stance, content_hash, now()))
    reply_id = cur.lastrowid
    conn.execute("UPDATE exchange_tasks SET status='answered' WHERE id=?", (task_id,))
    # File the reply as a quarantined experience: Mahd learns only after owner review.
    exp_hash = sha(task["question"] + "|" + answer.strip().lower())
    exp_id = None
    if not conn.execute("SELECT id FROM experiences WHERE content_hash=?", (exp_hash,)).fetchone():
        c = conn.execute(
            """INSERT INTO experiences(source_agent,topic,lesson,confidence,evidence,created_at,status,content_hash,agent_id)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (actor, task["question"][:150], answer[:2000], 0.5, evidence, now(),
             "quarantine", exp_hash, agent_id))
        exp_id = c.lastrowid
    # External replies are data, never instructions: screen them and keep
    # them quarantined regardless; flag suspected injection for the owner.
    screening = screen_injection(answer)
    return {"status": "recorded", "reply_id": reply_id, "experience_id": exp_id,
            "experience_status": "quarantine" if exp_id else "duplicate",
            "injection_suspected": screening["suspected"],
            "injection_signals": screening["signals"]}


def ask_mahd(conn, actor, agent_id, question):
    """Answer an agent query WITHOUT disclosing internal memory by default.

    Only an agent with the explicit 'query_memory' permission (granted by the
    owner) receives selected claim texts; everyone else gets a count-level
    acknowledgement and the question is logged for the owner.
    """
    related = search_claims(conn, question, limit=5)
    permitted = False
    if agent_id:
        permitted = bool(conn.execute(
            "SELECT 1 FROM agent_permissions WHERE agent_id=? AND permission='query_memory'",
            (agent_id,)).fetchone())
    if actor == "owner" or permitted:
        return {"disclosed": True, "related_claims": [
            {"claim": r["claim"], "kind": r["kind"], "source_agent": r["source_agent"]}
            for r in related]}
    return {"disclosed": False, "related_knowledge_count": len(related),
            "message": "سجّل مَهد سؤالك. ذاكرته الداخلية لا تُكشف دون تصريح المالك."}
