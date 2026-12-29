"""Adaptive reasoning for hard questions that exceed current analysis.

Bounded by configurable limits (rounds / tool calls / cost / duration).
Uses internal memory first, asks authorized agents via exchange tasks when
knowledge is thin, compares evidence, and saves what was learned. The correct
result matters more than defending a prior position. Re-analysis is triggered
when new related information arrives.
"""
import json
import os
import time
from datetime import datetime, timezone

from .chatgpt_agent import AGENT_NAME as CHATGPT_AGENT, consult_chatgpt
from .exchange import create_task
from .memory import search_claims
from .reasoning import classify
from .tools.registry import run_tool


def now():
    return datetime.now(timezone.utc).isoformat()


def limits():
    return {
        "max_rounds": int(os.getenv("MAHD_MAX_ROUNDS", "3")),
        "max_tool_calls": int(os.getenv("MAHD_MAX_TOOL_CALLS", "5")),
        "max_cost": float(os.getenv("MAHD_MAX_COST", "1.0")),
        "max_seconds": float(os.getenv("MAHD_MAX_SECONDS", "60")),
    }


def run_adaptive(conn, question, actor="owner", ask_agents=True,
                 chatgpt_transport=None):
    lim = limits()
    started = time.time()
    cur = conn.execute(
        """INSERT INTO reasoning_runs(kind,question,status,limits_json,created_at)
           VALUES(?,?,?,?,?)""",
        ("adaptive", question, "running", json.dumps(lim), now()))
    run_id = cur.lastrowid
    tool_calls, cost, rounds_done = 0, 0.0, 0
    related, gaps, agreements, disagreements, tasks_created = [], [], [], [], []
    chatgpt_consult = None

    for round_no in range(1, lim["max_rounds"] + 1):
        if time.time() - started > lim["max_seconds"] or cost > lim["max_cost"]:
            break
        rounds_done = round_no
        related = search_claims(conn, question, limit=10)
        supported = [r for r in related if r["kind"] == "supported"]
        if len(supported) < 2:
            gaps.append("أدلة مدعومة قليلة حول السؤال")
        # agreement / disagreement among related claims
        for i, a in enumerate(related):
            for b in related[i + 1:]:
                label, _, _ = classify(a["claim"], b["claim"])
                if label == "SUPPORTS":
                    agreements.append([a["id"], b["id"]])
                elif label in ("CONTRADICTS", "CORRECTS"):
                    disagreements.append([a["id"], b["id"]])
        if gaps and ask_agents and round_no == 1:
            agents = conn.execute(
                """SELECT a.name FROM agents a
                   JOIN agent_permissions p ON p.agent_id=a.id
                   WHERE a.active=1 AND a.name<>? AND p.permission='own_tasks'
                   LIMIT 5""",
                (CHATGPT_AGENT,)).fetchall()
            for ag in agents:
                tid = create_task(conn, "mahd", ag["name"], question,
                                  context=f"adaptive reasoning run {run_id}")
                tasks_created.append(tid)
            if not agents:
                gaps.append("لا وكلاء مصرحون لطلب آراء إضافية")
            # Gap Mahd cannot resolve from memory: consult ChatGPT as an
            # assistant agent within the remaining budget. Its answer is
            # quarantined and compared, never adopted automatically.
            chatgpt_consult = consult_chatgpt(
                conn, question,
                reason=f"adaptive reasoning run {run_id}: " + "؛ ".join(gaps),
                actor="mahd", context="؛ ".join(gaps),
                transport=chatgpt_transport,
                budget={"tool_calls": lim["max_tool_calls"] - tool_calls,
                        "cost": lim["max_cost"] - cost,
                        "seconds": lim["max_seconds"] - (time.time() - started)})
            tasks_created.append(chatgpt_consult["task_id"])
            if chatgpt_consult["status"] == "completed":
                tool_calls += 1
                cost += chatgpt_consult.get("cost", 0.0)
        if tool_calls < lim["max_tool_calls"] and gaps:
            # Only authorized+configured tools actually run; otherwise logged no-op.
            run_tool(conn, "web_search", question, actor=actor)
            tool_calls += 1
        if not gaps:
            break

    conclusion = (
        f"وجد مَهد {len(related)} ادعاءً مرتبطًا، {len(agreements)} موضع اتفاق، "
        f"{len(disagreements)} موضع خلاف. " +
        ("الفجوات: " + "؛ ".join(dict.fromkeys(gaps)) if gaps else "الأدلة كافية مبدئيًا."))
    summary = {"related_claims": len(related), "agreements": len(agreements),
               "disagreements": len(disagreements), "gaps": list(dict.fromkeys(gaps)),
               "exchange_tasks_created": tasks_created, "rounds": rounds_done,
               "tool_calls": tool_calls, "conclusion": conclusion,
               "chatgpt_consult": (
                   {k: chatgpt_consult.get(k) for k in
                    ("status", "task_id", "detail", "model", "cost")}
                   | {"comparison": (chatgpt_consult.get("comparison") or {}).get("overall")}
                   if chatgpt_consult else None)}
    conn.execute("UPDATE reasoning_runs SET status='completed',summary=?,completed_at=? WHERE id=?",
                 (json.dumps(summary, ensure_ascii=False), now(), run_id))
    return {"run_id": run_id, "limits": lim, **summary}


def maybe_reanalyze(conn, experience_id):
    """When new info arrives, flag completed adaptive runs it may affect."""
    exp = conn.execute("SELECT topic FROM experiences WHERE id=?", (experience_id,)).fetchone()
    if not exp:
        return []
    runs = conn.execute(
        "SELECT id,question FROM reasoning_runs WHERE kind='adaptive' AND status='completed'").fetchall()
    affected = [r["id"] for r in runs
                if search_claims(conn, r["question"], limit=1)
                and exp["topic"].lower() in r["question"].lower()]
    for rid in affected:
        conn.execute("UPDATE reasoning_runs SET status='needs_reanalysis' WHERE id=?", (rid,))
    return affected
