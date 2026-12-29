"""Part 11 isolated lab: synthetic data only, local backend only.

Covers fine-grained permissions, consultant read-only, agent feed quarantine,
A/B object authorization, owner-only operations, decision audit, persistence
across an app restart on the same DB, and isolated encrypted-backup restore.
"""
import sqlite3
import time

from fastapi.testclient import TestClient

from conftest import OWNER, approve_feed, make_agent

FEED = {
    "source_agent": "spoofed-name",
    "topic": "مختبر معزول",
    "lesson": "البيانات الاصطناعية في المختبر المعزول لا تدخل النواة قبل اعتماد المالك.",
    "confidence": 0.95,
    "evidence": "synthetic-lab",
}


def snapshot(db_file):
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    data = {}
    for table in ("experiences", "claims", "beliefs", "agents",
                  "agent_permissions", "exchange_tasks", "exchange_replies",
                  "backups"):
        data[table] = [dict(r) for r in conn.execute(
            f"SELECT * FROM {table} ORDER BY rowid").fetchall()]
    conn.close()
    return data


def test_fine_grained_permissions_and_consultant_read_only(client, owner):
    feed_only = make_agent(client, owner, "feed-only", ["feed"])
    ask_only = make_agent(client, owner, "ask-only", ["ask"])
    tasks_only = make_agent(client, owner, "tasks-only", ["own_tasks"])
    consultant = make_agent(client, owner, "consultant", ["consultant"])

    # Default agent permissions are explicit and listed without key hashes.
    make_agent(client, owner, "default-agent")
    agents = {a["name"]: a for a in client.get("/api/agents", headers=owner).json()["agents"]}
    assert agents["default-agent"]["permissions"] == ["ask", "feed", "own_tasks"]
    assert "key_hash" not in agents["default-agent"]

    # feed-only: feed goes to quarantine, nothing else.
    r = client.post("/api/feed", json=FEED, headers=feed_only)
    assert r.status_code == 200 and r.json()["status"] == "quarantine"
    assert client.post("/api/exchange/ask", json={"question": "مختبر؟"},
                       headers=feed_only).status_code == 403
    assert client.get("/api/exchange/tasks/inbox", headers=feed_only).status_code == 403
    assert client.post("/api/exchange/tasks",
                       json={"to_agent": "mahd", "question": "سؤال؟"},
                       headers=feed_only).status_code == 403

    # ask-only / tasks-only cannot feed.
    assert client.post("/api/feed", json=FEED, headers=ask_only).status_code == 403
    assert client.post("/api/feed", json=FEED, headers=tasks_only).status_code == 403
    assert client.post("/api/exchange/ask", json={"question": "مختبر؟"},
                       headers=tasks_only).status_code == 403

    # own_tasks: sees and answers only its own task.
    task_id = client.post(
        "/api/exchange/tasks",
        json={"to_agent": "tasks-only", "question": "ما نتيجة المختبر؟"},
        headers=owner).json()["task_id"]
    inbox = client.get("/api/exchange/tasks/inbox", headers=tasks_only).json()["tasks"]
    assert [t["id"] for t in inbox] == [task_id]
    reply = client.post(f"/api/exchange/tasks/{task_id}/reply",
                        json={"answer": "نتيجة اصطناعية للمراجعة"},
                        headers=tasks_only)
    assert reply.status_code == 200
    assert reply.json()["experience_status"] == "quarantine"

    # consultant: discussion only, no disclosure and no writes at all.
    ask = client.post("/api/exchange/ask", json={"question": "المختبر المعزول"},
                      headers=consultant)
    assert ask.status_code == 200 and ask.json()["disclosed"] is False
    assert client.post("/api/feed", json=FEED, headers=consultant).status_code == 403
    assert client.post("/api/exchange/tasks",
                       json={"to_agent": "mahd", "question": "اقتراح؟"},
                       headers=consultant).status_code == 403
    assert client.get("/api/exchange/tasks/inbox", headers=consultant).status_code == 403
    assert client.post(f"/api/exchange/tasks/{task_id}/reply",
                       json={"answer": "كتابة ممنوعة"},
                       headers=consultant).status_code == 403

    # Consultant cannot be granted write/memory permissions in one identity.
    bad = client.post("/api/agents", json={
        "name": "bad-consultant", "permissions": ["consultant", "feed"]},
        headers=owner)
    assert bad.status_code == 422
    bad = client.post("/api/agents/consultant/permissions",
                      json={"permissions": ["consultant", "query_memory"]},
                      headers=owner)
    assert bad.status_code == 422


def test_ab_cross_access_owner_ops_and_db_unchanged_after_denials(
        client, owner, tmp_path):
    db_file = tmp_path / "mahd_test.db"
    a = make_agent(client, owner, "agent-a")
    b = make_agent(client, owner, "agent-b")
    exp_id = client.post("/api/feed", json=FEED, headers=a).json()["id"]
    task_id = client.post(
        "/api/exchange/tasks",
        json={"to_agent": "agent-a", "question": "سؤال خاص بالوكيل أ؟"},
        headers=owner).json()["task_id"]

    before = snapshot(db_file)
    denied = [
        client.get("/api/exchange/tasks/inbox", headers=b),
        client.post(f"/api/exchange/tasks/{task_id}/reply",
                    json={"answer": "رد من غير صاحب المهمة"}, headers=b),
        client.post(f"/api/exchange/tasks/999999/reply",
                    json={"answer": "مهمة غير موجودة"}, headers=b),
        client.get("/api/state", headers=b),
        client.post(f"/api/approve/{exp_id}", headers=b),
        client.post(f"/api/reject/{exp_id}", headers=b),
        client.post("/api/agents", json={"name": "evil"}, headers=b),
        client.post("/api/agents/agent-a/disable", headers=b),
        client.post("/api/agents/agent-a/rotate-key", json={}, headers=b),
        client.post("/api/agents/agent-a/revoke-key", headers=b),
        client.post("/api/agents/agent-a/permissions",
                    json={"permissions": ["feed", "ask", "own_tasks", "query_memory"]},
                    headers=b),
        client.post("/api/admin/agents/agent-a/contain",
                    json={"reason": "محاولة غير مالك"}, headers=b),
        client.post("/api/admin/backup", headers=b),
        client.post("/api/admin/backup/restore",
                    json={"filename": "x.db.enc"}, headers=b),
        client.request("DELETE", f"/api/exchange/tasks/{task_id}", headers=b),
        client.request("PUT", f"/api/approve/{exp_id}", headers=b),
        client.request("PATCH", "/api/agents/agent-a", headers=b),
    ]
    # B's own inbox is allowed but must not contain A's task.
    assert denied[0].status_code == 200
    assert task_id not in [t["id"] for t in denied[0].json()["tasks"]]
    assert [r.status_code for r in denied[1:]] == [
        403, 404, 403, 403, 403, 403, 403, 403, 403, 403, 403, 403, 403,
        405, 405, 405]
    # Re-read DB: protected data unchanged (audit/rate rows may grow).
    assert snapshot(db_file) == before

    # Mass assignment / identity spoofing fields are rejected, no row created.
    for extra in ({"role": "owner"}, {"agent_id": 1}, {"status": "accepted"},
                  {"owner": True}):
        r = client.post("/api/feed", json={**FEED, **extra}, headers=a)
        assert r.status_code == 422
    assert snapshot(db_file)["experiences"] == before["experiences"]

    # Decision audit: complete fields, deny records, and no secret values.
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM authorization_decisions ORDER BY id").fetchall()]
    conn.close()
    assert rows and all(r["request_id"] and r["actor"] and r["action"]
                        and r["resource"] and r["decision"] in ("allow", "deny")
                        and r["reason"] and r["policy_version"] == "part11-v1"
                        and r["created_at"] for r in rows)
    assert any(r["actor"] == "agent-b" and r["decision"] == "deny"
               and r["reason"] == "object_not_owned" for r in rows)
    assert any(r["actor"] == "agent-b" and r["decision"] == "deny"
               and r["reason"] == "owner_only" for r in rows)
    blob = repr(rows)
    assert OWNER not in blob
    assert a["X-API-Key"] not in blob and b["X-API-Key"] not in blob


def test_synthetic_data_persists_after_app_restart_same_db(client, owner):
    agent = make_agent(client, owner, "persist-agent")
    fed = client.post("/api/feed", json=FEED, headers=agent).json()
    assert fed["status"] == "quarantine"
    approve_feed(client, owner, fed)
    before = client.get("/api/state", headers=owner).json()
    assert before["total_experiences"] == 1 and before["claims_total"] >= 1

    import main
    with TestClient(main.app) as restarted:  # new app lifecycle, same DB_PATH
        after = restarted.get("/api/state", headers=owner).json()
        assert after["total_experiences"] == before["total_experiences"]
        assert after["claims_total"] == before["claims_total"]
        assert after["experiences"][0]["lesson"] == FEED["lesson"]
        # Agent identity/permissions also persist; new feed still quarantines.
        again = restarted.post(
            "/api/feed",
            json={**FEED, "lesson": "بيانات اصطناعية ثانية بعد إعادة التشغيل للتحقق."},
            headers=agent)
        assert again.status_code == 200 and again.json()["status"] == "quarantine"


def test_isolated_encrypted_backup_restore_counts_and_function(
        client, owner, monkeypatch, tmp_path):
    monkeypatch.setenv("MAHD_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("MAHD_BACKUP_KEY", "isolated-test-backup-key-only")
    agent = make_agent(client, owner, "restore-agent")
    approve_feed(client, owner,
                 client.post("/api/feed", json=FEED, headers=agent).json())
    backup = client.post("/api/admin/backup", headers=owner)
    assert backup.status_code == 200, backup.text
    info = backup.json()
    assert info["encrypted"] is True and info["integrity"] == "ok"
    assert info["counts"]["experiences"] == 1

    # Mutate after backup, then restore in isolation and measure it.
    approve_feed(client, owner, client.post(
        "/api/feed",
        json={**FEED, "topic": "بعد النسخة",
              "lesson": "تجربة اصطناعية أضيفت بعد النسخة ويجب أن تزول بالاستعادة."},
        headers=agent).json())
    assert client.get("/api/state", headers=owner).json()["total_experiences"] == 2

    started = time.perf_counter()
    restored = client.post("/api/admin/backup/restore",
                           json={"filename": info["filename"]}, headers=owner)
    elapsed = time.perf_counter() - started
    assert restored.status_code == 200, restored.text
    assert elapsed < 30  # recorded bound for the isolated exercise
    assert restored.json()["counts"]["experiences"] == 1
    state = client.get("/api/state", headers=owner).json()
    assert state["total_experiences"] == 1
    assert state["experiences"][0]["lesson"] == FEED["lesson"]

    # Function after restore: owner discussion search finds restored claim,
    # while a plain agent still gets no internal-memory disclosure.
    owner_ask = client.post("/api/exchange/ask",
                            json={"question": "المختبر المعزول"}, headers=owner)
    assert owner_ask.json()["disclosed"] is True
    assert owner_ask.json()["related_claims"]
    agent_ask = client.post("/api/exchange/ask",
                            json={"question": "المختبر المعزول"}, headers=agent)
    assert agent_ask.json()["disclosed"] is False
