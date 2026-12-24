"""Targeted tests for Siemens firmware/CVE matching and Hybrid Rule + Conduit Policy detection."""

from __future__ import annotations

from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient

from app.core.config import settings
from app.domain.vulnerabilities import match_device_advisories
from app.main import create_app
from app.ml.constants import DEFAULT_DEVICE_IDS, build_channel_names
from app.repositories.models import Device
from app.services.rule_engine import (
    DeclarativeSignatureRule,
    RuleEngine,
    evaluate_hybrid_rules,
)

ADMIN_HEADERS = {"X-API-Key": settings.admin_api_key}
ANALYST_HEADERS = {"X-API-Key": settings.analyst_api_key}


def test_siemens_firmware_cve_matching() -> None:
    vuln = match_device_advisories("AS-Terfi 2 SIMATIC S7-1200", "v4.4.1")
    cve_ids = {a["cve_id"] for a in vuln}
    assert "CVE-2022-38465" in cve_ids
    assert "CVE-2023-28489" in cve_ids

    patched = match_device_advisories("AS-Terfi 2 SIMATIC S7-1200", "v4.6.1")
    assert patched == []

    fw_vuln = match_device_advisories("AS-Aritma OT Firewall", "v7.2.4")
    assert any(a["cve_id"] == "CVE-2023-27997" and a["severity"] == "CRITICAL" for a in fw_vuln)


def test_hybrid_signature_and_cross_segment_conduit_policy() -> None:
    channels = build_channel_names(DEFAULT_DEVICE_IDS)
    raw = np.zeros(len(channels), dtype=np.float32)

    devs = {
        1: Device(id=1, name="AS-Terfi 1 SIMATIC S7-1200", ip_address="192.168.41.10", device_type="plc", zone="Zone-L1-Wastewater-Pump1"),
        13: Device(id=13, name="IS-Aritma SIMATIC S7-1200", ip_address="192.168.31.10", device_type="plc", zone="Zone-L2-Potable-Plant"),
    }

    # Inject Modbus write burst on dev 1 (Wastewater) + badcomm burst on dev 13 (Potable) -> triggers BOTH signature & conduit violation!
    raw[channels.index("d1_snmp_setreq")] = 18.0
    raw[channels.index("d1_syslog_warn")] = 5.0
    raw[channels.index("d13_snmp_badcomm")] = 30.0

    matches = evaluate_hybrid_rules(raw, channels, devs)
    rule_ids = [m.rule_id for m in matches]
    assert "OT-CONDUIT-001" in rule_ids
    assert "OT-SIG-002" in rule_ids
    assert "OT-SIG-001" in rule_ids
    assert matches[0].category == "conduit"


def test_multiple_signatures_on_single_device_are_not_shadowed() -> None:
    channels = build_channel_names(DEFAULT_DEVICE_IDS)
    raw = np.zeros(len(channels), dtype=np.float32)
    devs = {
        1: Device(
            id=1,
            name="AS-Terfi 1 SIMATIC S7-1200",
            ip_address="192.168.41.10",
            device_type="plc",
            zone="Zone-L1-Wastewater-Pump1",
        ),
    }
    raw[channels.index("d1_snmp_setreq")] = 15.0
    raw[channels.index("d1_syslog_warn")] = 4.0
    raw[channels.index("d1_snmp_badcomm")] = 25.0
    raw[channels.index("d1_ping_ports")] = 5.0
    raw[channels.index("d1_ping_loss")] = 75.0

    matches = evaluate_hybrid_rules(raw, channels, devs)
    rule_ids = {m.rule_id for m in matches}
    assert rule_ids == {"OT-SIG-001", "OT-SIG-002", "OT-SIG-003", "OT-SIG-004"}
    # Highest severity (CRITICAL) sorted first
    assert matches[0].rule_id == "OT-SIG-002"


def test_rule_engine_supports_runtime_custom_rule_registration() -> None:
    """OCP verification: custom OT signature rules register cleanly without modifying engine code."""
    engine = RuleEngine()
    engine.register_rule(
        DeclarativeSignatureRule(
            rule_id="OT-SIG-999",
            title="Excessive SNMP Polling Flood",
            protocol="SNMP",
            severity="HIGH",
            predicate=lambda ctx: ctx.features.get("snmp_inpkts", 0.0) >= 1500.0,
            attack_type_fn=lambda _ctx: "SNMP Traffic Spike",
            evidence_fn=lambda ctx: f"snmp_inpkts={ctx.features['snmp_inpkts']:.0f}/min on {ctx.device_name}",
        )
    )
    assert "OT-SIG-999" in engine.registered_rule_ids()

    channels = build_channel_names(DEFAULT_DEVICE_IDS)
    raw = np.zeros(len(channels), dtype=np.float32)
    raw[channels.index("d1_snmp_inpkts")] = 2200.0
    devs = {
        1: Device(
            id=1,
            name="AS-Terfi 1 SIMATIC S7-1200",
            ip_address="192.168.41.10",
            device_type="plc",
            zone="Zone-L1-Wastewater-Pump1",
        ),
    }

    matches = engine.evaluate(raw, channels, devs)
    assert any(m.rule_id == "OT-SIG-999" and "2200" in m.evidence for m in matches)


def test_devices_cve_enrichment_conduit_policy_api_and_hybrid_incident(tmp_path: Path) -> None:
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'hybrid_test.db'}",
        models_dir=settings.models_dir,
        start_background=False,
    )
    with TestClient(app) as client:
        devs = client.get("/api/v1/devices", headers=ANALYST_HEADERS)
        assert devs.status_code == 200
        items = devs.json()
        assert len(items) == 28
        assert all(d["firmware_version"] for d in items)
        assert any(d["critical_cve_count"] > 0 for d in items)
        assert any(d["critical_cve_count"] == 0 for d in items)

        pols = client.get("/api/v1/policies/conduits", headers=ANALYST_HEADERS)
        assert pols.status_code == 200
        assert any(p["action"] == "DENY" for p in pols.json())

        # Trigger Modbus write simulation -> both ML and OT-SIG-002 match => HYBRID detection source
        client.post(
            "/api/v1/anomaly/config",
            json={"active_model": "tranad", "calibration_mode": False, "threshold": 0.005},
            headers=ADMIN_HEADERS,
        )
        sim = client.post(
            "/api/v1/anomaly/simulate",
            json={"attack_type": "Modbus Write Command Anomaly", "severity": 1.0, "duration": 2},
            headers=ADMIN_HEADERS,
        )
        assert sim.status_code == 200
        incs = client.get("/api/v1/incidents", headers=ANALYST_HEADERS).json()["items"]
        assert len(incs) >= 1
        assert incs[0]["detection_source"] == "HYBRID"
