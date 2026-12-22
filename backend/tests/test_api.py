"""Targeted FastAPI contract, RBAC, SIEM workflow, and WebSocket smoke tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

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
