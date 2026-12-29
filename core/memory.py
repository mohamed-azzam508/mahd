"""Mahd independent memory: retrieval, source tracing, conflicts, history.

Memory is private by default. These helpers are only called from owner-
authorized paths, or from the exchange gateway which filters what leaves.
Nothing here deletes knowledge: contradictions are kept side by side and
belief changes are versioned.
"""
import re

_WORD = re.compile(r"[\w\u0600-\u06FF]+", re.UNICODE)
STOP = {"the", "a", "an", "is", "are", "of", "to", "in", "and", "or",
        "في", "من", "إلى", "على", "أن", "إن", "ما", "هو", "هي", "و"}


def tokens(text):
    return {t.lower() for t in _WORD.findall(text or "") if t.lower() not in STOP and len(t) > 1}


def search_claims(conn, query, limit=20):
    """Return prior claims sharing vocabulary with query, best overlap first."""
    q = tokens(query)
    if not q:
        return []
    rows = conn.execute(
        """SELECT c.*, e.source_agent, e.topic FROM claims c
           JOIN experiences e ON e.id=c.experience_id
           WHERE e.status='accepted' ORDER BY c.id DESC LIMIT 500""").fetchall()
    scored = []
    for r in rows:
        overlap = len(q & tokens(r["claim"] + " " + (r["topic"] or "")))
        if overlap:
            scored.append((overlap, dict(r)))
    scored.sort(key=lambda x: -x[0])
    return [r for _, r in scored[:limit]]


def related_concepts(conn, name, limit=20):
    row = conn.execute("SELECT id FROM concepts WHERE name=?", (name,)).fetchone()
    if not row:
        return []
    rows = conn.execute(
        """SELECT r.relation, a.name from_name, b.name to_name, r.experience_id
           FROM relations r JOIN concepts a ON a.id=r.from_concept
           JOIN concepts b ON b.id=r.to_concept
           WHERE r.from_concept=? OR r.to_concept=? LIMIT ?""",
        (row["id"], row["id"], limit)).fetchall()
    return [dict(r) for r in rows]


def claim_sources(conn, claim_id):
    rows = conn.execute(
        """SELECT c.id claim_id, c.claim, c.kind, c.evidence, e.id experience_id,
                  e.source_agent, e.topic, e.created_at, e.status
           FROM claims c JOIN experiences e ON e.id=c.experience_id WHERE c.id=?""",
        (claim_id,)).fetchone()
    return dict(rows) if rows else None


def conflicts(conn, limit=50):
    """All recorded contradictions; both sides are preserved, never deleted."""
    rows = conn.execute(
        """SELECT f.*, a.claim new_claim, b.claim prior_claim
           FROM reasoning_findings f
           LEFT JOIN claims a ON a.id=f.claim_id
           LEFT JOIN claims b ON b.id=f.prior_claim_id
           WHERE f.classification IN ('CONTRADICTS','CORRECTS')
           ORDER BY f.id DESC LIMIT ?""", (limit,)).fetchall()
    return [dict(r) for r in rows]


def knowledge_history(conn, limit=100):
    rows = conn.execute(
        "SELECT * FROM memory_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def belief_history(conn, belief_id):
    rows = conn.execute(
        "SELECT * FROM belief_versions WHERE belief_id=? ORDER BY version",
        (belief_id,)).fetchall()
    return [dict(r) for r in rows]
