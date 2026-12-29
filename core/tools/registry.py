"""Unified, authorized gateway for external tools and model providers.

Rules enforced here:
- A tool must be registered AND authorized (MAHD_AUTHORIZED_TOOLS) to run.
- No shell/system commands, no arbitrary code from external agents.
- No external call is made when the provider key is not configured.
- Mahd's database, secrets and keys are never sent to a provider; only the
  explicit query string the caller passes.
"""
import ast
import operator
import os
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).isoformat()


class Tool:
    def __init__(self, name, kind, description, requires_env=None, handler=None):
        self.name, self.kind, self.description = name, kind, description
        self.requires_env, self.handler = requires_env, handler

    def configured(self):
        return not self.requires_env or bool(os.getenv(self.requires_env))


_REGISTRY = {}


def register(tool):
    _REGISTRY[tool.name] = tool
    return tool


def authorized_names():
    raw = os.getenv("MAHD_AUTHORIZED_TOOLS", "calculator")
    return {n.strip() for n in raw.split(",") if n.strip()}


def list_tools():
    return [{"name": t.name, "kind": t.kind, "description": t.description,
             "configured": t.configured(), "authorized": t.name in authorized_names()}
            for t in _REGISTRY.values()]


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.Pow: operator.pow, ast.Mod: operator.mod,
        ast.USub: operator.neg}


def _safe_calc(expr):
    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](ev(node.left), ev(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](ev(node.operand))
        raise ValueError("expression not allowed")
    return ev(ast.parse(str(expr), mode="eval"))


register(Tool("calculator", "calculation", "حساب آمن دون تنفيذ كود",
              handler=lambda q: {"result": _safe_calc(q)}))
register(Tool("web_search", "search", "بحث معلومات خارجي (يتطلب مفتاح مزود)",
              requires_env="MAHD_SEARCH_API_KEY"))
register(Tool("llm_provider", "model", "نموذج لغوي خارجي عبر واجهة موحدة (يتطلب مفتاح مزود)",
              requires_env="MAHD_LLM_API_KEY"))


def _chatgpt_handler(query):
    # Lazy import: core.chatgpt_agent reads authorized_names from here.
    from ..chatgpt_agent import ask_openai
    return ask_openai(query)


register(Tool("chatgpt", "model",
              "استشارة ChatGPT كوكيل مساعد (OPENAI_API_KEY من بيئة المالك فقط)",
              requires_env="OPENAI_API_KEY", handler=_chatgpt_handler))
register(Tool("source_verifier", "verification", "تحقق من المصادر (يتطلب مفتاح مزود)",
              requires_env="MAHD_VERIFIER_API_KEY"))


def run_tool(conn, name, query, actor="owner"):
    """Run a registered+authorized+configured tool; log every attempt."""
    tool = _REGISTRY.get(name)
    if tool is None:
        status, output = "unknown_tool", {"error": "tool not registered"}
    elif name not in authorized_names():
        status, output = "unauthorized", {"error": "tool not authorized by owner"}
    elif not tool.configured():
        # No provider key configured -> absolutely no external call.
        status, output = "not_configured", {"error": f"{tool.requires_env} not configured; no external call made"}
    elif tool.handler is None:
        status, output = "not_implemented", {"error": "provider adapter not installed yet"}
    else:
        try:
            output, status = tool.handler(query), "completed"
        except Exception as e:  # noqa: BLE001 - reported, never raised to caller
            output, status = {"error": str(e)}, "failed"
    if conn is not None:
        conn.execute(
            """INSERT INTO tool_runs(tool_name,actor,status,input_summary,output_summary,cost,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (name, actor, status, str(query)[:200], str(output)[:500],
             output.get("cost", 0) if isinstance(output, dict) else 0, now()))
    return {"tool": name, "status": status, "output": output}
