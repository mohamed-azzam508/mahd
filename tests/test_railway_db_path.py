"""Railway regression: DB_PATH in a not-yet-existing directory.

A fresh volume / nested DB_PATH used to crash db() and public_stats with
sqlite3.OperationalError: unable to open database file, and /api/state
without a key returned 500 instead of 403 because the owner guard opened
the DB before rejecting.
"""
import os

from fastapi.testclient import TestClient

OWNER = "test-owner-key"


def _client(monkeypatch, db_file):
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("MAHD_API_KEY", OWNER)
    import main
    main.db._backed_up = False
    main._rate.clear()
    return TestClient(main.app, raise_server_exceptions=False)


def test_db_creates_missing_parent_directory(tmp_path, monkeypatch):
    db_file = tmp_path / "data" / "nested" / "mahd.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    import main
    main.db._backed_up = False
    conn = main.db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM experiences").fetchone()[0] == 0
    finally:
        conn.close()
    assert db_file.exists()


def test_public_stats_on_fresh_nested_db_returns_zero_aggregates(tmp_path, monkeypatch):
    db_file = tmp_path / "volume" / "mahd.db"
    client = _client(monkeypatch, db_file)
    r = client.get("/api/public/stats")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body == {"total_experiences": 0, "stage": "وليد (Newborn)", "level": 1,
                    "claims_total": 0, "concepts_total": 0, "beliefs_total": 0}
    assert db_file.exists()


def test_state_without_key_rejected_before_any_db_access(tmp_path, monkeypatch):
    db_file = tmp_path / "not-created" / "mahd.db"
    client = _client(monkeypatch, db_file)
    r = client.get("/api/state")
    assert r.status_code == 403, r.text
    # Proof the rejection happened before DB access: nothing was created.
    assert not db_file.exists()
    assert not db_file.parent.exists()


def test_state_with_wrong_key_is_403_not_500_on_nested_db(tmp_path, monkeypatch):
    db_file = tmp_path / "volume" / "mahd.db"
    client = _client(monkeypatch, db_file)
    r = client.get("/api/state", headers={"X-API-Key": "wrong-key"})
    assert r.status_code == 403, r.text


def test_state_with_owner_key_works_on_fresh_nested_db(tmp_path, monkeypatch):
    db_file = tmp_path / "volume" / "mahd.db"
    client = _client(monkeypatch, db_file)
    r = client.get("/api/state", headers={"X-API-Key": OWNER})
    assert r.status_code == 200, r.text
    assert r.json()["total_experiences"] == 0
