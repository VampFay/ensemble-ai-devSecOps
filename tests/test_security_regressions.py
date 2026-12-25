"""API, WebSocket, deduplication, and alerting security regression tests."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app as app_module
import ensemble_ai.crypto as crypto
import ensemble_ai.db as db
from ensemble_ai import workflow


@pytest.fixture()
def secure_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENSEMBLE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENSEMBLE_ADMIN_API_KEY", "regression-secret")
    monkeypatch.delenv("ENSEMBLE_ALLOW_UNAUTH_LOCAL", raising=False)
    crypto._fernet = None
    crypto._key_initialized = False
    crypto.init_key()

    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "scratch" / "state.db"))
    db.invalidate_state_cache()
    db.init_db()
    app_module._ws_connections_per_ip.clear()

    with TestClient(app_module.app) as client:
        yield client


def test_api_trigger_requires_auth_and_deduplicates_count(secure_client: TestClient) -> None:
    payload = {
        "sast_report": {
            "results": [
                {
                    "path": "mock_app/cloud_python/invoice_service.py",
                    "check_id": "python.lang.security.audit.ssrf",
                    "extra": {"message": "SSRF detected"},
                }
            ]
        }
    }
    assert secure_client.post("/api/trigger", json=payload).status_code == 401

    headers = {"X-API-Key": "regression-secret"}
    first = secure_client.post("/api/trigger", json=payload, headers=headers)
    assert first.status_code == 200
    assert first.json()["vulnerabilities_created"] == 1

    second = secure_client.post("/api/trigger", json=payload, headers=headers)
    assert second.status_code == 200
    assert second.json()["vulnerabilities_created"] == 0


def test_audit_log_limit_bounds_enforced(secure_client: TestClient) -> None:
    headers = {"X-API-Key": "regression-secret"}
    assert secure_client.get("/api/audit_log?limit=0", headers=headers).status_code == 422
    assert secure_client.get("/api/audit_log?limit=501", headers=headers).status_code == 422
    assert secure_client.get("/api/audit_log?limit=10", headers=headers).status_code == 200


def test_fail_closed_when_admin_key_unset_and_local_flag_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ENSEMBLE_ADMIN_API_KEY", raising=False)
    monkeypatch.delenv("ENSEMBLE_ALLOW_UNAUTH_LOCAL", raising=False)
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "scratch" / "state.db"))
    db.invalidate_state_cache()
    db.init_db()

    with TestClient(app_module.app) as client:
        assert client.get("/api/vulns").status_code == 401
        assert client.post("/approve").status_code == 401


def test_websocket_rate_limit_enforced(secure_client: TestClient) -> None:
    sub = ["ensemble-v1", "regression-secret"]
    sockets = []
    try:
        for _ in range(app_module._WS_MAX_PER_IP):
            cm = secure_client.websocket_connect("/ws", subprotocols=sub)
            ws = cm.__enter__()
            ws.receive_json()
            sockets.append(cm)

        with pytest.raises(WebSocketDisconnect) as exc_info:
            with secure_client.websocket_connect("/ws", subprotocols=sub) as ws:
                ws.receive_json()
        assert exc_info.value.code == 1013
    finally:
        for cm in sockets:
            cm.__exit__(None, None, None)


def test_slack_webhook_blocks_non_slack_ssrf_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "http://169.254.169.254/latest/meta-data/")
    with patch("ensemble_ai.workflow.http.client.HTTPSConnection") as mock_open:
        workflow._send_slack_alert("test alert")
        mock_open.assert_not_called()
