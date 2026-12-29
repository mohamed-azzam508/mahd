import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.expanduser("~/workspace/.pylibs"))
import pytest
from fastapi.testclient import TestClient

OWNER = "test-owner-key"

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "mahd_test.db"))
    monkeypatch.setenv("MAHD_API_KEY", OWNER)
    monkeypatch.delenv("MAHD_SEARCH_API_KEY", raising=False)
    monkeypatch.delenv("MAHD_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("MAHD_AUTHORIZED_TOOLS", raising=False)
    import main
    main.db._backed_up = False
    main._rate.clear()
    return TestClient(main.app)

@pytest.fixture()
def owner():
    return {"X-API-Key": OWNER}

def make_agent(client, owner, name, permissions=None):
    body = {"name": name}
    if permissions is not None:
        body["permissions"] = permissions
    r = client.post("/api/agents", json=body, headers=owner)
    assert r.status_code == 200, r.text
    return {"X-API-Key": r.json()["api_key"]}

def approve_feed(client, owner, result):
    """Agent feed lands in quarantine; owner approval moves it to core."""
    if result.get("status") == "quarantine" and not result.get("injection_suspected"):
        r = client.post(f"/api/approve/{result['id']}", headers=owner)
        assert r.status_code == 200, r.text
        return {**result, "status": "accepted", "accepted": True}
    return result
