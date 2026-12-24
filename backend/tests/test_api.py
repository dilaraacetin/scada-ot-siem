"""Targeted FastAPI contract, RBAC, SIEM workflow, and WebSocket smoke tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.config import settings
from app.main import create_app

ADMIN_HEADERS = {"X-API-Key": settings.admin_api_key}
ANALYST_HEADERS = {"X-API-Key": settings.analyst_api_key}


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'api_test.db'}",
        models_dir=settings.models_dir,
        start_background=False,
    )
    return TestClient(app)


def test_auth_and_rbac_boundaries(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Public health check requires no auth and sets security headers
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        assert h.headers.get("X-Content-Type-Options") == "nosniff"

        # Missing API key -> 401
        assert client.get("/api/v1/devices").status_code == 401

        # Analyst can read devices, but is forbidden (403) on admin endpoints
        assert client.get("/api/v1/devices", headers=ANALYST_HEADERS).status_code == 200
        assert (
            client.post("/api/v1/anomaly/config", json={"active_model": "tranad"}, headers=ANALYST_HEADERS).status_code
            == 403
        )
        assert client.post("/api/v1/anomaly/reset", headers=ANALYST_HEADERS).status_code == 403

        # Admin succeeds on config update
        r = client.post("/api/v1/anomaly/config", json={"active_model": "tranad"}, headers=ADMIN_HEADERS)
        assert r.status_code == 200 and "active_model" in r.json()["updated"]


def test_end_to_end_simulation_incident_triage_cef_and_benchmark(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Set low threshold and exit calibration mode so simulated attack triggers an Incident
        r_cfg = client.post(
            "/api/v1/anomaly/config",
            json={"active_model": "tranad", "calibration_mode": False, "threshold": 0.005},
            headers=ADMIN_HEADERS,
        )
        assert r_cfg.status_code == 200

        # Trigger realistic Modbus attack (2 steps)
        sim = client.post(
            "/api/v1/anomaly/simulate",
            json={"attack_type": "Modbus Write Command Anomaly", "severity": 1.0, "duration": 2},
            headers=ADMIN_HEADERS,
        )
        assert sim.status_code == 200
        assert sim.json()["count"] == 2

        # Incident must be created and correlated
        incs = client.get("/api/v1/incidents", headers=ANALYST_HEADERS)
        assert incs.status_code == 200
        items = incs.json()["items"]
        assert len(items) >= 1
        inc_id = items[0]["id"]
        assert items[0]["mitre_id"] == "T0855"
        assert len(items[0]["xai"]["top_features"]) == 5

        # Analyst triages the incident
        tri = client.patch(
            f"/api/v1/incidents/{inc_id}",
            json={"status": "INVESTIGATING", "analyst_notes": "Escalated to plant OT lead"},
            headers=ANALYST_HEADERS,
        )
        assert tri.status_code == 200
        assert tri.json()["status"] == "INVESTIGATING"

        # CEF export endpoint returns valid CEF:0 line
        cef = client.get(f"/api/v1/incidents/{inc_id}/cef", headers=ANALYST_HEADERS)
        assert cef.status_code == 200
        assert cef.text.startswith("CEF:0|SCADA-OT-SIEM|")

        # Audit log captured triage & admin actions
        audit = client.get("/api/v1/audit", headers=ANALYST_HEADERS)
        assert audit.status_code == 200
        actions = {row["action"] for row in audit.json()}
        assert "INCIDENT_TRIAGE" in actions and "SIMULATE_ATTACK" in actions

        # Offline benchmark summary is served cleanly
        bench = client.get("/api/v1/evaluation/benchmark", headers=ANALYST_HEADERS)
        assert bench.status_code == 200
        assert bench.json()["offline_benchmark"] is not None


def test_websocket_auth_and_connection(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        with client.websocket_connect(f"/ws/live?api_key={settings.analyst_api_key}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "connected"

        # Invalid API key must be rejected with close code 1008
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/live?api_key=wrong-key") as ws:
                ws.receive_json()
        assert exc_info.value.code == 1008


def test_security_hardening_device_validation_ssrf_and_reset(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # REST endpoints must reject query-string API key (header-only prevents log leakage)
        assert client.get(f"/api/v1/devices?api_key={settings.analyst_api_key}").status_code == 401

        # Default active_model is ensemble
        health = client.get("/api/v1/health").json()
        assert health["active_model"] == "ensemble"

        # Malformed or flag-injection IPv4 address rejected (422)
        bad_ip = client.post(
            "/api/v1/devices",
            json={"name": "Rogue", "ip_address": "-c 1 127.0.0.1"},
            headers=ADMIN_HEADERS,
        )
        assert bad_ip.status_code == 422

        # Valid device created (201), duplicate IP rejected (409)
        ok_dev = client.post(
            "/api/v1/devices",
            json={"name": "Backup PLC", "ip_address": "192.168.99.10", "zone": "Zone-L1-Potable-Pump1"},
            headers=ADMIN_HEADERS,
        )
        assert ok_dev.status_code == 201
        dup_dev = client.post(
            "/api/v1/devices",
            json={"name": "Backup PLC 2", "ip_address": "192.168.99.10"},
            headers=ADMIN_HEADERS,
        )
        assert dup_dev.status_code == 409

        # SSRF webhook URL blocked with 400
        ssrf = client.post(
            "/api/v1/anomaly/config",
            json={"webhook_url": "http://169.254.169.254/latest/meta-data/"},
            headers=ADMIN_HEADERS,
        )
        assert ssrf.status_code == 400

        # Calibrate with insufficient baseline scores returns 400
        cal = client.post(
            "/api/v1/anomaly/calibrate",
            json={"model": "gdn", "pct": 99.5, "method": "robust_percentile", "apply": True},
            headers=ADMIN_HEADERS,
        )
        assert cal.status_code == 400

        # Reset returns recalibrating=True and resets calibration_mode
        rst = client.post("/api/v1/anomaly/reset", headers=ADMIN_HEADERS)
        assert rst.status_code == 200
        assert rst.json()["recalibrating"] is True


def test_rate_limiter_enforces_per_ip_limit(tmp_path: Path) -> None:
    orig_limit = settings.rate_limit_per_minute
    settings.rate_limit_per_minute = 30
    try:
        with _make_client(tmp_path) as client:
            # 30 requests from IP A succeed, 31st gets 429
            for _ in range(30):
                assert client.get("/api/v1/health", headers={"X-Real-IP": "203.0.113.10"}).status_code == 200
            assert client.get("/api/v1/health", headers={"X-Real-IP": "203.0.113.10"}).status_code == 429
            # Distinct IP B behind reverse proxy still succeeds
            assert client.get("/api/v1/health", headers={"X-Real-IP": "203.0.113.11"}).status_code == 200
    finally:
        settings.rate_limit_per_minute = orig_limit
