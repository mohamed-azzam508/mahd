"""Owner hardening: TOTP second factor, dual-key rotation, persistent
lockout, encrypted backups + restore, belief re-examination."""
import os
import sqlite3

from conftest import OWNER, approve_feed, make_agent
from core import owner_security

TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # test-only base32 secret


def feed(client, headers, topic, lesson, approve=True):
    r = client.post("/api/feed", json={
        "source_agent": "agent-x", "topic": topic, "lesson": lesson,
        "confidence": 0.9, "evidence": "مرجع"}, headers=headers)
    assert r.status_code == 200, r.text
    result = r.json()
    # Agent feed is quarantined by policy; these legacy scenarios seed core
    # knowledge, so the owner explicitly approves non-injection items.
    if approve and result.get("status") == "quarantine" and not result.get("injection_suspected"):
        return approve_feed(client, {"X-API-Key": "test-owner-key"}, result)
    return result


def test_totp_required_for_sensitive_owner_ops_only(client, owner, monkeypatch):
    agent = make_agent(client, owner, "pre-totp")  # no secret yet: unchanged
    monkeypatch.setenv("MAHD_OWNER_TOTP_SECRET", TOTP_SECRET)
    # sensitive POST without/with wrong code is refused
    r = client.post("/api/agents", json={"name": "needs-totp"}, headers=owner)
    assert r.status_code == 401 and r.json()["reason"] == "totp_missing_or_malformed"
    r = client.post("/api/agents", json={"name": "needs-totp"},
                    headers={**owner, "X-Owner-TOTP": "000000"})
    assert r.status_code in (401, 429)  # invalid (unless it is the real code)
    # correct current code authorises exactly one sensitive operation
    code = owner_security.totp_at(TOTP_SECRET)
    r = client.post("/api/agents", json={"name": "needs-totp"},
                    headers={**owner, "X-Owner-TOTP": code})
    assert r.status_code == 200, r.text
    # replay of the same code is refused
    r = client.post("/api/agents", json={"name": "replay"},
                    headers={**owner, "X-Owner-TOTP": code})
    assert r.status_code == 401 and r.json()["reason"] == "totp_replay"
    # read-only owner route needs the key only; agents unaffected
    assert client.get("/api/state", headers=owner).status_code == 200
    assert feed(client, agent, "أمن", "العامل الثاني يحمي عمليات المالك الحساسة.", approve=False)["status"] == "quarantine"


def test_owner_key_rotation_dual_acceptance_and_revocation(client, owner, monkeypatch, tmp_path):
    monkeypatch.setenv("MAHD_API_KEY_NEXT", "next-owner-key")
    nxt = {"X-API-Key": "next-owner-key"}
    assert client.get("/api/state", headers=owner).status_code == 200
    assert client.get("/api/state", headers=nxt).status_code == 200
    assert client.post("/api/agents", json={"name": "via-next"}, headers=nxt).status_code == 200
    # audit records the slot, never the key value
    conn = sqlite3.connect(str(tmp_path / "mahd_test.db"))
    details = [r[0] for r in conn.execute(
        "SELECT detail FROM audit_logs WHERE action='owner_auth'").fetchall()]
    conn.close()
    assert any("key_slot=next" in d for d in details), details
    assert all("next-owner-key" not in d and OWNER not in d for d in details)
    # finish rotation: drop the old key, it stops working immediately
    monkeypatch.delenv("MAHD_API_KEY")
    assert client.get("/api/state", headers=owner).status_code == 403
    assert client.get("/api/state", headers=nxt).status_code == 200


def test_owner_lockout_persistent_agents_unaffected(client, owner, monkeypatch, tmp_path):
    agent = make_agent(client, owner, "still-works")
    monkeypatch.setenv("MAHD_OWNER_LOCKOUT_THRESHOLD", "3")
    monkeypatch.setenv("MAHD_OWNER_LOCKOUT_SECONDS", "600")
    wrong = {"X-API-Key": "guessed-key"}
    assert client.get("/api/state", headers=wrong).status_code == 403
    assert client.get("/api/state", headers=wrong).status_code == 403
    r = client.get("/api/state", headers=wrong)
    assert r.status_code == 429 and r.json()["retry_after_seconds"] > 0
    # even the correct owner key is locked out temporarily
    assert client.get("/api/state", headers=owner).status_code == 429
    # legitimate agents keep working during the owner lockout
    assert feed(client, agent, "استمرارية", "الوكلاء الشرعيون لا يتأثرون بقفل المالك.", approve=False)["status"] == "quarantine"
    # lock + counter persist in DB (survive restart); simulate expiry
    conn = sqlite3.connect(str(tmp_path / "mahd_test.db"))
    row = conn.execute("SELECT failed_count, locked_until_epoch FROM owner_auth_state WHERE id=1").fetchone()
    assert row[0] >= 3 and row[1] > 0
    alerts = [r[0] for r in conn.execute("SELECT kind FROM security_alerts").fetchall()]
    conn.execute("UPDATE owner_auth_state SET locked_until_epoch=0 WHERE id=1")
    conn.commit(); conn.close()
    assert "owner_auth_failure" in alerts or "owner_lockout_blocked" in alerts
    # after expiry the owner returns and success resets the counter
    assert client.get("/api/state", headers=owner).status_code == 200
    assert client.get("/api/state", headers=wrong).status_code == 403


def test_encrypted_backup_verify_tamper_and_restore(client, owner, monkeypatch, tmp_path):
    monkeypatch.setenv("MAHD_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("MAHD_BACKUP_KEY", "test-backup-passphrase")
    agent = make_agent(client, owner, "backup-src")
    feed(client, agent, "نسخ", "النسخة المشفرة تحمي ذاكرة مَهد من التسريب.")
    r = client.post("/api/admin/backup", headers=owner)
    assert r.status_code == 200, r.text
    info = r.json()
    assert info["encrypted"] and info["filename"].endswith(".db.enc")
    assert info["integrity"] == "ok" and info["plaintext_sha256"]
    blob = (tmp_path / "backups" / info["filename"]).read_bytes()
    assert "النسخة المشفرة".encode() not in blob  # no plaintext leakage
    v = client.post("/api/admin/backup/verify",
                    json={"filename": info["filename"]}, headers=owner)
    assert v.status_code == 200 and v.json()["integrity"] == "ok"
    assert v.json()["plaintext_sha256"] == info["plaintext_sha256"]
    # wrong key cannot verify
    monkeypatch.setenv("MAHD_BACKUP_KEY", "wrong-passphrase")
    assert client.post("/api/admin/backup/verify",
                       json={"filename": info["filename"]}, headers=owner).status_code == 422
    monkeypatch.setenv("MAHD_BACKUP_KEY", "test-backup-passphrase")
    # tampering is detected and restore is refused
    tampered = tmp_path / "backups" / "tampered.db.enc"
    data = bytearray(blob); data[-40] ^= 0xFF
    tampered.write_bytes(bytes(data))
    assert client.post("/api/admin/backup/verify",
                       json={"filename": "tampered.db.enc"}, headers=owner).status_code == 422
    assert client.post("/api/admin/backup/restore",
                       json={"filename": "tampered.db.enc"}, headers=owner).status_code == 422
    # good restore rolls memory back, after a safety backup
    feed(client, agent, "بعد النسخة", "تجربة أضيفت بعد النسخة الاحتياطية المشفرة.")
    assert client.get("/api/state", headers=owner).json()["total_experiences"] == 2
    r = client.post("/api/admin/backup/restore",
                    json={"filename": info["filename"]}, headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["safety_backup"].endswith(".db.enc")
    assert client.get("/api/state", headers=owner).json()["total_experiences"] == 1


def test_backup_schedule_optional_and_status(client, owner, monkeypatch, tmp_path):
    monkeypatch.setenv("MAHD_BACKUP_DIR", str(tmp_path / "backups"))
    status = client.get("/api/admin/backup/schedule", headers=owner).json()
    assert status["enabled"] is False and status["encrypted"] is False
    monkeypatch.setenv("MAHD_BACKUP_INTERVAL_HOURS", "24")
    monkeypatch.setenv("MAHD_BACKUP_KEY", "sched-passphrase")
    import main
    made = main.run_scheduled_backup_once()
    assert made["encrypted"] and made["filename"].endswith(".db.enc")
    status = client.get("/api/admin/backup/schedule", headers=owner).json()
    assert status["enabled"] and status["interval_hours"] == 24
    assert status["last_backup"]["filename"] == made["filename"]


def _belief_under_review(client, owner):
    a1 = make_agent(client, owner, "src-one")
    a2 = make_agent(client, owner, "src-two")
    for headers, text in (
            (a1, "التوحيد مرجعية مَهد الأولى. يزن الأدلة في ضوئه دائمًا."),
            (a2, "التوحيد أساس بناء معرفة مَهد. لا يتبع أي نموذج أو وكيل.")):
        feed(client, headers, "التوحيد", text)
    belief = client.get("/api/state", headers=owner).json()["beliefs"][0]
    assert client.post("/api/admin/agents/src-one/contain",
                       json={"reason": "مصدر ملوث"}, headers=owner).status_code == 200
    listed = client.get("/api/admin/beliefs/under-review", headers=owner).json()["beliefs"]
    assert any(b["id"] == belief["id"] for b in listed)
    return belief


def test_belief_reexamine_reapprove_with_evidence(client, owner):
    belief = _belief_under_review(client, owner)
    r = client.post(f"/api/beliefs/{belief['id']}/reexamine", json={
        "decision": "reapprove",
        "evidence": "المصدر الثاني المستقل يؤيد نفس المضمون، والتلويث كان في المصدر الأول فقط."},
        headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["trust_status"] == "trusted"
    # approval path works again; a second re-examination is refused
    assert client.post(f"/api/beliefs/{belief['id']}/approve", headers=owner).status_code == 200
    assert client.post(f"/api/beliefs/{belief['id']}/reexamine", json={
        "decision": "reject", "evidence": "محاولة ثانية"}, headers=owner).status_code == 409


def test_belief_reexamine_reject_keeps_history(client, owner):
    belief = _belief_under_review(client, owner)
    r = client.post(f"/api/beliefs/{belief['id']}/reexamine", json={
        "decision": "reject",
        "evidence": "الأدلة المتبقية بعد عزل المصدر الملوث لا تكفي للاعتماد."},
        headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "rejected" and r.json()["trust_status"] == "untrusted"
    state = client.get("/api/state", headers=owner).json()
    kept = [b for b in state["beliefs"] if b["id"] == belief["id"]]
    assert kept and "لا تكفي" in (kept[0]["trust_reason"] or "")
