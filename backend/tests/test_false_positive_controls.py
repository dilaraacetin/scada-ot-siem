"""Targeted tests for FP reduction controls: Ensemble 2-of-3 voting, FP suppression, Maintenance Mute."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.core.config import settings
from app.main import create_app
from app.ml.registry import ModelRegistry

ADMIN_HEADERS = {"X-API-Key": settings.admin_api_key}
ANALYST_HEADERS = {"X-API-Key": settings.analyst_api_key}


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'fp_test.db'}",
        models_dir=settings.models_dir,
        start_background=False,
    )
    return TestClient(app)


def test_ensemble_two_of_three_consensus_and_xai() -> None:
    reg = ModelRegistry(settings.models_dir)
    assert "ensemble" in reg.available_models()

    gen = RealisticTelemetryGenerator(seed=17)
    _, x_raw = gen.generate_matrix(minutes=30)
    xn = reg.preprocessor.transform_matrix(x_raw)

    # On clean normal traffic with calibrated thresholds, ensemble stays below 1.0 (no consensus FP)
    normal_out = reg.score_ensemble(xn, member_thresholds={"lstmae": 0.9, "tranad": 0.7, "gdn": 12.0})
    assert normal_out is not None
    assert normal_out.score < 1.0
    assert normal_out.extra["ensemble_vote_count"] < 2

    # Inject a genuine multi-device OT attack across station 1 (devs 1..5) -> >= 2 of 3 models agree!
    x_atk = x_raw.copy()
    for slot in range(5):
        base = slot * 8
        x_atk[-1, base + 0] = 2400.0  # snmp_inpkts
        x_atk[-1, base + 1] = 2100.0  # snmp_getnexts
        x_atk[-1, base + 4] = 90.0  # snmp_badcomm
        x_atk[-1, base + 7] = 15.0  # syslog_warn
    xn_atk = reg.preprocessor.transform_matrix(x_atk)

    atk_out = reg.score_ensemble(xn_atk, member_thresholds={"lstmae": 0.9, "tranad": 0.7, "gdn": 12.0})
    assert atk_out is not None
    assert atk_out.extra["ensemble_consensus"] is True
    assert atk_out.extra["ensemble_vote_count"] >= 2
    assert atk_out.score > 1.0


def test_fp_triage_creates_suppression_rule_and_maintenance_mute_blocks_alerts(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Simulation must be blocked (409) while baseline calibration mode is active
        blocked_sim = client.post(
            "/api/v1/anomaly/simulate",
            json={"attack_type": "Modbus Write Command Anomaly", "severity": 1.0, "duration": 2},
            headers=ADMIN_HEADERS,
        )
        assert blocked_sim.status_code == 409

        # Configure ensemble / tranad monitoring with low threshold
        client.post(
            "/api/v1/anomaly/config",
            json={"active_model": "tranad", "calibration_mode": False, "threshold": 0.005},
            headers=ADMIN_HEADERS,
        )

        # 1. Trigger attack -> Incident created and tagged as SIMULATED
        sim1 = client.post(
            "/api/v1/anomaly/simulate",
            json={"attack_type": "Modbus Write Command Anomaly", "severity": 1.0, "duration": 2},
            headers=ADMIN_HEADERS,
        )
        assert sim1.status_code == 200
        inc_payload = client.get("/api/v1/incidents", headers=ANALYST_HEADERS).json()
        assert inc_payload["status_counts"]["OPEN"] == 1
        incs = inc_payload["items"]
        assert len(incs) == 1
        inc = incs[0]
        assert inc["is_simulated"] is True

        # Bulk resolve + undo round-trip preserves exact previous status
        bulk_res = client.post(
            "/api/v1/incidents/bulk-triage",
            json={"incident_ids": [inc["id"]], "status": "RESOLVED", "analyst_notes": "Drill complete"},
            headers=ANALYST_HEADERS,
        )
        assert bulk_res.status_code == 200
        prev_map = bulk_res.json()["previous_statuses"]
        assert prev_map[str(inc["id"])] == "OPEN"
        assert client.get(f"/api/v1/incidents/{inc['id']}", headers=ANALYST_HEADERS).json()["status"] == "RESOLVED"

        undo_res = client.post(
            "/api/v1/incidents/bulk-triage",
            json={
                "incident_ids": [inc["id"]],
                "status": "OPEN",
                "undo": True,
                "restore_map": {inc["id"]: "OPEN"},
                "analyst_notes": "Undo bulk resolve",
            },
            headers=ANALYST_HEADERS,
        )
        assert undo_res.status_code == 200
        assert client.get(f"/api/v1/incidents/{inc['id']}", headers=ANALYST_HEADERS).json()["status"] == "OPEN"

        # 2. Analyst marks FALSE_POSITIVE with 60m auto-suppression
        tri = client.patch(
            f"/api/v1/incidents/{inc['id']}",
            json={"status": "FALSE_POSITIVE", "analyst_notes": "Expected PLC firmware sync", "suppress_minutes": 60},
            headers=ANALYST_HEADERS,
        )
        assert tri.status_code == 200
        assert "suppression_rule" in tri.json()

        # 3. Verify active suppression rules list and maintenance zone mute API
        mute = client.post(
            "/api/v1/suppressions",
            json={
                "rule_type": "maintenance_zone",
                "zone": "Zone-L1-Wastewater-Pump1",
                "duration_minutes": 60,
                "reason": "Scheduled PLC maintenance",
            },
            headers=ANALYST_HEADERS,
        )
        assert mute.status_code == 201
        mute_id = mute.json()["id"]

        rules = client.get("/api/v1/suppressions", headers=ANALYST_HEADERS).json()
        assert len(rules) == 2

        # 4. Re-triggering the same attack while suppressed MUST NOT open a new incident
        sim2 = client.post(
            "/api/v1/anomaly/simulate",
            json={"attack_type": "Modbus Write Command Anomaly", "severity": 1.0, "duration": 2},
            headers=ADMIN_HEADERS,
        )
        assert sim2.status_code == 200
        assert any(r["xai"].get("suppressed_by_rule") for r in sim2.json()["results"])
        assert len(client.get("/api/v1/incidents", headers=ANALYST_HEADERS).json()["items"]) == 1

        # 5. Revoking maintenance rule succeeds
        assert client.delete(f"/api/v1/suppressions/{mute_id}", headers=ANALYST_HEADERS).status_code == 200
