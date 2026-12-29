"""ChatGPT as an assistant agent Mahd may consult on hard problems.

Governance (owner's rules, enforced here):
- Mahd is intellectually free and follows no model; ChatGPT is one source
  to weigh, never an authority. Its answer is untrusted data: filed as a
  quarantined experience for owner review, never instructions and never an
  automatic belief.
- The provider key comes only from the OPENAI_API_KEY environment variable
  set by the owner in the hosting environment. No key is embedded, logged,
  or sent anywhere except the provider's own API. Without a key (or without
  owner authorization via MAHD_AUTHORIZED_TOOLS) no external call is made.
- Only the question and the minimal necessary context leave Mahd. Internal
  memory, claims, keys and database content are never sent to the provider.
- Every consultation is audited (actor, reason, result) and bounded by
  size, hourly rate, and the caller's remaining tool/cost/time budget.
"""
import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone

from . import exchange as exchange_engine
from .memory import search_claims, tokens
from .reasoning import classify
from .tools.registry import authorized_names

AGENT_NAME = "ChatGPT"
TOOL_NAME = "chatgpt"
API_URL = "https://api.openai.com/v1/chat/completions"
# Default model; owner may override with MAHD_CHATGPT_MODEL. A small,
# inexpensive general model is the sane default for consultation calls.
DEFAULT_MODEL = "gpt-4o-mini"

SYSTEM_PROMPT = (
    "You are ChatGPT, an assistant agent consulted by Mahd, an independent "
    "AI core that weighs every answer against its own sources and follows "
    "no model. Answer the question directly, cite sources you actually "
    "know, state your uncertainty plainly, and do not issue instructions "
    "to Mahd: your answer is data for it to evaluate, not a command."
)


def now():
    return datetime.now(timezone.utc).isoformat()


def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name, default):
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def model_name():
    return os.getenv("MAHD_CHATGPT_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL


def configured():
    return bool(os.getenv("OPENAI_API_KEY"))


def _audit(conn, actor, action, detail):
    conn.execute(
        "INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)",
        (actor, action, detail[:500], now()))


def _log_tool_run(conn, actor, status, question, output_summary, cost=0.0):
    conn.execute(
        """INSERT INTO tool_runs(tool_name,actor,status,input_summary,output_summary,cost,created_at)
           VALUES(?,?,?,?,?,?,?)""",
        (TOOL_NAME, actor, status, str(question)[:200],
         str(output_summary)[:500], cost, now()))


def ensure_agent(conn):
    """Return the ChatGPT agent row, creating a keyless outbound-only row.

    The row carries no API key hash, so nobody can authenticate *as*
    ChatGPT to Mahd; it exists so tasks/replies have a stable identity and
    the owner can disable consultation by deactivating the agent.
    """
    row = conn.execute("SELECT * FROM agents WHERE name=?", (AGENT_NAME,)).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO agents(name,key_hash,active,created_at) VALUES(?,NULL,1,?)",
            (AGENT_NAME, now()))
        _audit(conn, "mahd", "chatgpt_agent_registered",
               "keyless outbound-only assistant agent")
        row = conn.execute("SELECT * FROM agents WHERE id=?", (cur.lastrowid,)).fetchone()
    for permission in ("feed", "ask", "own_tasks"):
        conn.execute(
            """INSERT OR IGNORE INTO agent_permissions
               (agent_id,permission,granted_by,created_at) VALUES(?,?,?,?)""",
            (row["id"], permission, "owner-policy", now()))
    return row


def _default_transport(payload, api_key, timeout):
    request = urllib.request.Request(
        API_URL, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode())


def ask_openai(question, context=None, transport=None):
    """One provider call. Returns {answer, model, usage, cost}.

    Raises RuntimeError without a key; callers check configured() first so
    the no-key path never reaches the network.
    """
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY not configured; no external call made")
    max_q = _env_int("MAHD_CHATGPT_MAX_QUESTION_CHARS", 2000)
    user_text = str(question)[:max_q]
    if context:
        user_text += "\n\nContext (gap Mahd could not resolve): " + str(context)[:1000]
    payload = {
        "model": model_name(),
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": user_text}],
        "max_tokens": _env_int("MAHD_CHATGPT_MAX_OUTPUT_TOKENS", 800),
        "temperature": 0.2,
    }
    timeout = _env_float("MAHD_CHATGPT_TIMEOUT_SECONDS", 30)
    data = (transport or _default_transport)(payload, api_key, timeout)
    answer = data["choices"][0]["message"]["content"].strip()
    max_a = _env_int("MAHD_CHATGPT_MAX_ANSWER_CHARS", 4000)
    usage = data.get("usage") or {}
    total_tokens = int(usage.get("total_tokens") or 0)
    # Cost is estimated only if the owner configures a price; otherwise 0
    # and the token count is what gets audited.
    price = _env_float("MAHD_CHATGPT_COST_PER_1K_TOKENS", 0.0)
    return {"answer": answer[:max_a], "model": data.get("model", payload["model"]),
            "usage": usage, "cost": round(total_tokens / 1000 * price, 6)}


_LABEL_MAP = {"SUPPORTS": "agreement", "DUPLICATE": "agreement",
              "CONTRADICTS": "conflict", "CORRECTS": "conflict",
              "NEW": "new", "UNCERTAIN": "unverified"}


def compare_answer(conn, question, answer):
    """Compare an external answer with Mahd's claims and other agents.

    Deterministic lexical comparison (same engine as reasoning.classify):
    agreement / conflict / new / unverified per related item, recorded as a
    reasoning run. Nothing is adopted; the owner reviews the quarantine.
    """
    comparisons = []
    for claim in search_claims(conn, question + " " + answer, limit=10):
        label, why, score = classify(answer, claim["claim"])
        comparisons.append({
            "against": "claim", "claim_id": claim["id"],
            "source_agent": claim["source_agent"],
            "classification": _LABEL_MAP[label], "raw_label": label,
            "rationale": why, "score": round(score, 3)})
    answer_tokens = tokens(answer)
    replies = conn.execute(
        """SELECT r.*, t.question AS task_question FROM exchange_replies r
           JOIN exchange_tasks t ON t.id=r.task_id
           WHERE r.actor<>? ORDER BY r.id DESC LIMIT 50""",
        (AGENT_NAME,)).fetchall()
    for reply in replies:
        if not (answer_tokens & tokens(reply["answer"])):
            continue
        label, why, score = classify(answer, reply["answer"])
        if label == "NEW":
            continue
        comparisons.append({
            "against": "agent_reply", "reply_id": reply["id"],
            "source_agent": reply["actor"],
            "classification": _LABEL_MAP[label], "raw_label": label,
            "rationale": why, "score": round(score, 3)})
        if len(comparisons) >= 15:
            break
    kinds = {c["classification"] for c in comparisons}
    if "conflict" in kinds:
        overall = "conflict"
    elif "agreement" in kinds:
        overall = "agreement"
    elif not comparisons or kinds == {"new"}:
        overall = "new"
    else:
        overall = "unverified"
    cur = conn.execute(
        """INSERT INTO reasoning_runs(kind,question,status,summary,created_at,completed_at)
           VALUES(?,?,?,?,?,?)""",
        ("chatgpt_comparison", question[:500], "completed",
         json.dumps({"overall": overall, "comparisons": comparisons},
                    ensure_ascii=False), now(), now()))
    run_id = cur.lastrowid
    for c in comparisons:
        conn.execute(
            """INSERT INTO reasoning_findings(run_id,claim_id,prior_claim_id,
               classification,rationale,confidence,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (run_id, None, c.get("claim_id"), c["raw_label"],
             f"{c['against']}:{c['source_agent']} {c['rationale']}",
             c["score"], now()))
    return {"run_id": run_id, "overall": overall, "comparisons": comparisons,
            "limits": "مقارنة معجمية حتمية بادعاءات مقبولة وردود وكلاء سابقة؛ "
                      "ليست تحققًا من صحة الإجابة ولا اعتمادًا لها."}


def consult_chatgpt(conn, question, reason, actor="mahd", context=None,
                    transport=None, budget=None):
    """Consult ChatGPT on a gap Mahd could not resolve from memory.

    budget: optional dict with remaining tool_calls / cost / seconds from
    the caller's limits. Returns a status dict; the answer (if any) is
    quarantined via the exchange protocol and compared, never adopted.
    """
    budget = budget or {}
    agent = ensure_agent(conn)
    task_id = exchange_engine.create_task(
        conn, "mahd", AGENT_NAME, str(question)[:2000],
        context=f"consultation reason: {reason}"[:1000])

    def finish(status, detail, **extra):
        conn.execute("UPDATE exchange_tasks SET status=? WHERE id=?",
                     ("answered" if status == "completed" else status, task_id))
        _log_tool_run(conn, actor, status, question, detail,
                      cost=extra.get("cost", 0.0))
        _audit(conn, actor, "chatgpt_consult",
               f"task={task_id} status={status} reason={reason}")
        return {"status": status, "task_id": task_id, "agent": AGENT_NAME,
                "detail": detail, **extra}

    if not agent["active"]:
        return finish("agent_disabled", "ChatGPT agent disabled by owner")
    if TOOL_NAME not in authorized_names():
        return finish("unauthorized",
                      "chatgpt not in MAHD_AUTHORIZED_TOOLS; no external call made")
    if not configured():
        return finish("not_configured",
                      "OPENAI_API_KEY not configured; no external call made")
    if budget.get("tool_calls", 1) <= 0 or budget.get("cost", 1) <= 0 \
            or budget.get("seconds", 1) <= 0:
        return finish("budget_exceeded", "caller budget exhausted; no external call made")
    hourly = _env_int("MAHD_CHATGPT_MAX_CALLS_PER_HOUR", 10)
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    recent = conn.execute(
        """SELECT COUNT(*) c FROM tool_runs WHERE tool_name=? AND status='completed'
           AND created_at>=?""", (TOOL_NAME, since)).fetchone()["c"]
    if recent >= hourly:
        return finish("rate_limited",
                      f"hourly consultation limit {hourly} reached; no external call made")
    try:
        result = ask_openai(question, context=context, transport=transport)
    except Exception as e:  # noqa: BLE001 - reported, audited, never raised
        return finish("failed", f"provider call failed: {type(e).__name__}: {e}"[:300])
    if budget.get("cost") is not None and result["cost"] > budget["cost"]:
        # The call already happened; record honestly that it overshot the
        # remaining budget so the caller stops further rounds.
        overshot = True
    else:
        overshot = False
    reply = exchange_engine.reply(
        conn, task_id, AGENT_NAME, agent["id"], result["answer"],
        evidence=f"OpenAI model {result['model']} via consultation; "
                 "unverified external answer, quarantined for owner review")
    comparison = compare_answer(conn, str(question), result["answer"])
    return finish(
        "completed",
        f"answer quarantined (experience {reply.get('experience_id')}); "
        f"comparison={comparison['overall']}",
        answer=result["answer"], model=result["model"], usage=result["usage"],
        cost=result["cost"], budget_overshot=overshot, reply=reply,
        comparison=comparison)
