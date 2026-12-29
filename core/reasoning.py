"""Cognitive analysis engine: compare new claims with prior knowledge.

Classification: NEW / SUPPORTS / CONTRADICTS / CORRECTS / DUPLICATE / UNCERTAIN.
Wording differences alone are not logical contradictions: polarity must flip
on substantially overlapping content.
"""
import json
import re
from datetime import datetime, timezone

from .memory import tokens, search_claims

NEGATION = {"not", "no", "never", "false", "لا", "ليس", "ليست", "لم", "لن", "غير", "خطأ", "ينفي"}
CORRECTION = re.compile(r"(تصحيح|الصحيح هو|correct(ion|ed)?|actually|في الحقيقة)", re.I)


def now():
    return datetime.now(timezone.utc).isoformat()


def _negated(text):
    return bool(tokens(text) & NEGATION)


def classify(new_claim, prior_claim):
    """Classify one new claim against one prior claim. Returns (label, rationale, score)."""
    a, b = tokens(new_claim), tokens(prior_claim)
    if not a or not b:
        return "UNCERTAIN", "نص قصير جدًا للمقارنة الموثوقة", 0.0
    if new_claim.strip().lower() == prior_claim.strip().lower():
        return "DUPLICATE", "نص مطابق لادعاء سابق", 1.0
    overlap = len(a & b) / max(1, min(len(a), len(b)))
    if overlap < 0.25:
        return "NEW", "لا تداخل جوهري مع المعرفة السابقة", overlap
    if CORRECTION.search(new_claim) and overlap >= 0.35:
        return "CORRECTS", "يصرّح بتصحيح معرفة سابقة متداخلة", overlap
    if overlap >= 0.5 and _negated(new_claim) != _negated(prior_claim):
        return "CONTRADICTS", "تداخل جوهري مع انقلاب في النفي/الإثبات", overlap
    if overlap >= 0.5:
        return "SUPPORTS", "تداخل جوهري بنفس الاتجاه", overlap
    return "UNCERTAIN", "تداخل جزئي لا يحسم العلاقة", overlap


def analyze_experience(conn, experience_id, actor="owner"):
    """Run comparison for every claim of an experience vs prior claims."""
    exp = conn.execute("SELECT * FROM experiences WHERE id=?", (experience_id,)).fetchone()
    if not exp:
        return None
    cur = conn.execute(
        "INSERT INTO reasoning_runs(kind,experience_id,question,status,created_at) VALUES(?,?,?,?,?)",
        ("experience_analysis", experience_id, exp["topic"], "running", now()))
    run_id = cur.lastrowid
    claims = conn.execute("SELECT * FROM claims WHERE experience_id=?", (experience_id,)).fetchall()
    findings = []
    for claim in claims:
        priors = [p for p in search_claims(conn, claim["claim"], limit=10)
                  if p["experience_id"] != experience_id]
        if not priors:
            label, why, score = "NEW", "لا معرفة سابقة مرتبطة", 0.0
            prior_id = None
        else:
            best = max(priors, key=lambda p: classify(claim["claim"], p["claim"])[2])
            label, why, score = classify(claim["claim"], best["claim"])
            prior_id = best["id"]
        conn.execute(
            """INSERT INTO reasoning_findings(run_id,claim_id,prior_claim_id,classification,rationale,confidence,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (run_id, claim["id"], prior_id, label, why, round(score, 3), now()))
        findings.append({"claim_id": claim["id"], "prior_claim_id": prior_id,
                         "classification": label, "rationale": why, "score": round(score, 3)})
    summary = {}
    for f in findings:
        summary[f["classification"]] = summary.get(f["classification"], 0) + 1
    conn.execute("UPDATE reasoning_runs SET status='completed',summary=?,completed_at=? WHERE id=?",
                 (json.dumps(summary, ensure_ascii=False), now(), run_id))
    return {"run_id": run_id, "experience_id": experience_id,
            "summary": summary, "findings": findings}
