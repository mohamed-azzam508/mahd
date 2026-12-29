"""Public-deployment package guards: fail closed, no docs, aggregate stats."""
import pytest


def _production(monkeypatch, **overrides):
    monkeypatch.setenv("MAHD_ENV", "production")
    monkeypatch.setenv("MAHD_API_KEY", "o" * 40)
    monkeypatch.setenv("MAHD_BACKUP_KEY", "b" * 40)
    monkeypatch.delenv("MAHD_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("MAHD_OWNER_TOTP_SECRET", raising=False)
    for name, value in overrides.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def test_production_refuses_without_owner_key(monkeypatch):
    import main
    _production(monkeypatch, MAHD_API_KEY=None)
    with pytest.raises(RuntimeError, match="MAHD_API_KEY"):
        main.validate_deployment_config()


def test_production_refuses_short_keys_and_wildcard_cors(monkeypatch):
    import main
    _production(monkeypatch, MAHD_API_KEY="short", MAHD_ALLOWED_ORIGINS="*")
    with pytest.raises(RuntimeError) as exc:
        main.validate_deployment_config()
    assert "MAHD_API_KEY" in str(exc.value)
    assert "MAHD_ALLOWED_ORIGINS" in str(exc.value)
    assert "short" not in str(exc.value)  # names only, never values


def test_production_refuses_without_backup_key(monkeypatch):
    import main
    _production(monkeypatch, MAHD_BACKUP_KEY=None)
    with pytest.raises(RuntimeError, match="MAHD_BACKUP_KEY"):
        main.validate_deployment_config()


def test_production_accepts_strong_config_and_valid_totp(monkeypatch):
    import base64
    import main
    secret = base64.b32encode(b"0123456789abcdef0123").decode()
    _production(monkeypatch, MAHD_ALLOWED_ORIGINS="https://example.com",
                MAHD_OWNER_TOTP_SECRET=secret)
    main.validate_deployment_config()  # must not raise


def test_local_mode_keeps_previous_behaviour(monkeypatch):
    import main
    monkeypatch.delenv("MAHD_ENV", raising=False)
    monkeypatch.delenv("MAHD_API_KEY", raising=False)
    main.validate_deployment_config()  # owner routes answer 503 instead


def test_docs_and_openapi_are_not_exposed(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_public_stats_are_aggregates_only(client):
    body = client.get("/api/public/stats").json()
    assert set(body) == {"total_experiences", "stage", "level",
                         "claims_total", "concepts_total", "beliefs_total"}
