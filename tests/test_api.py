"""Deterministic FastAPI endpoint and WebSocket tests."""

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app as app_module
import ensemble_ai.crypto as crypto
import ensemble_ai.db as db


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENSEMBLE_ADMIN_API_KEY", "test-secret-key")
    crypto._fernet = None
    crypto._key_initialized = False
    crypto.init_key()

    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "scratch" / "state.db"))
    db.invalidate_state_cache()
    db.init_db()

    with TestClient(app_module.app) as test_client:
        yield test_client

    db.invalidate_state_cache()


def test_health_metrics_and_security_headers(client):
    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"

    assert health_res.headers["X-Content-Type-Options"] == "nosniff"
    assert health_res.headers["X-Frame-Options"] == "DENY"
    assert health_res.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in health_res.headers["Content-Security-Policy"]

    metrics_res = client.get("/metrics")
    assert metrics_res.status_code == 200
    body = metrics_res.text
    assert "ensemble_swarm_critical_total" in body
    assert "ensemble_swarm_confidence" in body
    assert "ensemble_swarm_mttr_seconds" in body
    assert "ensemble_swarm_awaiting_approval" in body


def test_admin_endpoints_auth_and_actions(client):
    headers = {"X-API-Key": "test-secret-key"}
    bad_headers = {"X-API-Key": "wrong-key"}

    for method, path in (
        ("GET", "/api/vulns"),
        ("GET", "/api/audit_log"),
        ("POST", "/approve"),
        ("POST", "/reject"),
    ):
        assert client.request(method, path).status_code == 401
        assert client.request(method, path, headers=bad_headers).status_code == 401

    assert client.get("/api/vulns", headers=headers).status_code == 200
    assert client.get("/api/audit_log", headers=headers).status_code == 200

    approve_res = client.post("/approve", headers=headers)
    assert approve_res.status_code == 200
    assert approve_res.json() == {"status": "approved"}

    reject_res = client.post("/reject", headers=headers)
    assert reject_res.status_code == 200
    assert reject_res.json() == {"status": "rejected"}

    audit_entries = client.get("/api/audit_log", headers=headers).json()
    assert len(audit_entries) == 2


def test_api_trigger_sanitizes_400_errors_and_ingests_valid_payload(client):
    headers = {"X-API-Key": "test-secret-key"}

    bad_json_res = client.post(
        "/api/trigger",
        headers={**headers, "Content-Type": "application/json"},
        content="{not valid json",
    )
    assert bad_json_res.status_code == 400
    payload = bad_json_res.json()
    assert payload == {"error": "Invalid SAST trigger payload"}
    assert "Expecting" not in payload["error"]

    valid_res = client.post(
        "/api/trigger",
        headers=headers,
        json={
            "sast_report": {
                "results": [
                    {
                        "path": "/app/mock_app/cloud_python/invoice_service.py",
                        "check_id": "python.ssrf",
                        "extra": {"message": "SSRF detected"},
                    }
                ]
            }
        },
    )
    assert valid_res.status_code == 200
    assert valid_res.json() == {"status": "triggered", "vulnerabilities_created": 1}


def test_websocket_auth_rejection_and_success(client):
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws") as ws:
            ws.receive_json()
    assert exc_info.value.code == 4401

    with pytest.raises(WebSocketDisconnect) as bad_exc:
        with client.websocket_connect("/ws?api_key=wrong") as ws:
            ws.receive_json()
    assert bad_exc.value.code == 4401

    with client.websocket_connect("/ws", subprotocols=["ensemble-v1", "test-secret-key"]) as ws:
        initial_state = ws.receive_json()
        assert initial_state["active_agent"] == "IDLE"
