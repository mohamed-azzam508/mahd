"""ChatGPT assistant-agent integration: mock provider only, no network."""
import main
from core import chatgpt_agent
from core.adaptive_reasoning import run_adaptive
from tests.conftest import approve_feed, make_agent

FEED = {"source_agent": "agent-a", "topic": "الطاقة الشمسية",
        "lesson": "الطاقة الشمسية تخفض فواتير الكهرباء بنسبة ملحوظة.",
        "confidence": 0.9, "evidence": "دراسة موثقة"}


def mock_transport(answer, calls=None):
    def transport(payload, api_key, timeout):
        if calls is not None:
            calls.append(payload)
        assert api_key == "test-openai-key"
        return {"model": "mock-model",
                "choices": [{"message": {"content": answer}}],
                "usage": {"total_tokens": 120}}
    return transport


def enable(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    monkeypatch.setenv("MAHD_AUTHORIZED_TOOLS", "calculator,chatgpt")


def seed_claim(client, owner):
    agent = make_agent(client, owner, "agent-a")
    r = client.post("/api/feed", json=FEED, headers=agent)
    assert r.json()["status"] == "quarantine", r.text
    approve_feed(client, owner, r.json())


def test_no_key_safe_refusal_no_external_call(client, owner, monkeypatch):
    monkeypatch.setenv("MAHD_AUTHORIZED_TOOLS", "calculator,chatgpt")
    calls = []
    conn = main.db()
    result = chatgpt_agent.consult_chatgpt(
        conn, "مشكلة تقنية صعبة", "gap", transport=mock_transport("x", calls))
    conn.commit()
    assert result["status"] == "not_configured"
    assert calls == []  # provider never contacted
    audit = conn.execute(
        "SELECT detail FROM audit_logs WHERE action='chatgpt_consult'").fetchall()
    assert audit and "not_configured" in audit[-1]["detail"]
    conn.close()


def test_unauthorized_without_owner_authorization(client, owner, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    calls = []
    conn = main.db()
    result = chatgpt_agent.consult_chatgpt(
        conn, "سؤال", "gap", transport=mock_transport("x", calls))
    conn.commit(); conn.close()
    assert result["status"] == "unauthorized" and calls == []


def test_success_answer_quarantined_and_compared_agreement(client, owner, monkeypatch):
    enable(monkeypatch)
    seed_claim(client, owner)
    calls = []
    conn = main.db()
    result = chatgpt_agent.consult_chatgpt(
        conn, "هل الطاقة الشمسية تخفض فواتير الكهرباء؟", "gap",
        transport=mock_transport(
            "الطاقة الشمسية تخفض فواتير الكهرباء بنسبة ملحوظة فعلًا.", calls))
    conn.commit()
    assert result["status"] == "completed"
    assert result["reply"]["experience_status"] == "quarantine"
    exp = conn.execute("SELECT status,source_agent FROM experiences WHERE id=?",
                       (result["reply"]["experience_id"],)).fetchone()
    assert exp["status"] == "quarantine" and exp["source_agent"] == "ChatGPT"
    assert result["comparison"]["overall"] == "agreement"
    # Only the question left Mahd: no claim/memory text in the payload.
    sent = str(calls[0])
    assert "دراسة موثقة" not in sent and "test-openai-key" not in sent
    # No belief was auto-adopted from the answer.
    assert conn.execute("SELECT COUNT(*) c FROM beliefs").fetchone()["c"] == 0
    conn.close()


def test_comparison_conflict(client, owner, monkeypatch):
    enable(monkeypatch)
    seed_claim(client, owner)
    conn = main.db()
    result = chatgpt_agent.consult_chatgpt(
        conn, "هل الطاقة الشمسية تخفض فواتير الكهرباء؟", "gap",
        transport=mock_transport(
            "الطاقة الشمسية لا تخفض فواتير الكهرباء بنسبة ملحوظة أبدًا."))
    conn.commit(); conn.close()
    assert result["status"] == "completed"
    assert result["comparison"]["overall"] == "conflict"
    assert result["reply"]["experience_status"] == "quarantine"


def test_budget_exceeded_stops_before_call(client, owner, monkeypatch):
    enable(monkeypatch)
    calls = []
    conn = main.db()
    result = chatgpt_agent.consult_chatgpt(
        conn, "سؤال", "gap", transport=mock_transport("x", calls),
        budget={"tool_calls": 0, "cost": 1.0, "seconds": 60})
    conn.commit(); conn.close()
    assert result["status"] == "budget_exceeded" and calls == []


def test_adaptive_gap_consults_chatgpt_within_budget(client, owner, monkeypatch):
    enable(monkeypatch)
    conn = main.db()
    result = run_adaptive(conn, "مشكلة تقنية مجهولة تمامًا بلا ذاكرة",
                          chatgpt_transport=mock_transport("إجابة مقترحة للمراجعة."))
    conn.commit(); conn.close()
    assert result["chatgpt_consult"]["status"] == "completed"
    assert result["chatgpt_consult"]["comparison"] in (
        "new", "unverified", "agreement", "conflict")


def test_adaptive_budget_zero_never_calls(client, owner, monkeypatch):
    enable(monkeypatch)
    monkeypatch.setenv("MAHD_MAX_TOOL_CALLS", "0")
    calls = []
    conn = main.db()
    result = run_adaptive(conn, "مشكلة أخرى مجهولة",
                          chatgpt_transport=mock_transport("x", calls))
    conn.commit(); conn.close()
    assert result["chatgpt_consult"]["status"] == "budget_exceeded"
    assert calls == []


def test_owner_endpoint_no_key(client, owner, monkeypatch):
    monkeypatch.setenv("MAHD_AUTHORIZED_TOOLS", "calculator,chatgpt")
    r = client.post("/api/agents/chatgpt/consult",
                    json={"question": "مشكلة صعبة", "reason": "gap"}, headers=owner)
    assert r.status_code == 200 and r.json()["status"] == "not_configured"
    tools = client.get("/api/tools", headers=owner).json()["tools"]
    chatgpt = [t for t in tools if t["name"] == "chatgpt"][0]
    assert chatgpt["configured"] is False and chatgpt["authorized"] is True
