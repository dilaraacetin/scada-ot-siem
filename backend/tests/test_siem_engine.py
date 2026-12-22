"""Targeted tests for SIEM engine: real XAI, honest MITRE attribution, incident correlation, triage, CEF."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.collectors.realistic_feeder import RealisticTelemetryGenerator
from app.core.database import build_engine, init_db
from app.domain.mitre_ics import infer_attack_attribution
from app.ml.registry import ModelRegistry
from app.ml.xai import build_xai_explanation
from app.repositories.models import AuditLog, Device, Incident
from app.repositories.store import seed_default_devices
from app.services.cef_exporter import format_incident_cef
from app.services.incident_service import correlate_or_create_incident, transition_incident

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"


def _make_db(tmp_path: Path):
    eng = build_engine(f"sqlite:///{tmp_path / 'siem.db'}")
    init_db(eng)
    db = sessionmaker(bind=eng, autoflush=False, autocommit=False)()
    seed_default_devices(db)
    return db


def test_honest_attribution_and_real_xai_expected_vs_observed(tmp_path: Path) -> None:
    assert infer_attack_attribution(["unknown_sensor_x"]) == ("Unclassified OT Anomaly", "OT")
    assert infer_attack_attribution(["snmp_badcomm", "ping_loss"]) == ("Unauthorized PLC Access Attempt", "SNMP/SCADA")

    db = _make_db(tmp_path)
    devices = {d.id: d for d in db.scalars(select(Device)).all()}
    reg = ModelRegistry(MODELS_DIR)

    gen = RealisticTelemetryGenerator(seed=5)
    _, x_raw = gen.generate_matrix(minutes=30)
    # Inject a strong snmp_badcomm spike on Device 5 (index 4*8 + 4 = 36)
    x_raw[-1, 36] = 120.0
    xn = reg.preprocessor.transform_matrix(x_raw)

    inf = reg.score_and_explain("gdn", xn)
    assert inf is not None
    xai = build_xai_explanation(
        inf,
        reg.preprocessor,
        reg.channel_names,
        devices,
        threshold=1.5,
        raw_observed_row=x_raw[-1],
    )
    assert len(xai["top_features"]) == 5
    top0 = xai["top_features"][0]
    assert top0["observed"] > top0["expected"]
    assert top0["zone"].startswith("Zone-")
    assert "gdn_correlated_neighbors" in xai["model_context"]
    db.close()


def test_incident_correlation_triage_state_machine_and_audit(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    t0 = datetime(2026, 6, 15, 10, 0, 0)
    xai = {"primary_device_id": 1, "primary_device_name": "AS-Terfi 1 SIMATIC S7-1200", "primary_zone": "Zone-L1-Wastewater-Pump1"}

    # 4 consecutive hits within 10 minutes must correlate into ONE Incident
    inc_ids = set()
    for i, sc in enumerate((2.1, 3.8, 2.9, 3.2)):
        inc, created = correlate_or_create_incident(
            db,
            model="gdn",
            timestamp=t0 + timedelta(minutes=i),
            score=sc,
            threshold=1.5,
            severity="HIGH" if sc < 3.5 else "CRITICAL",
            attack_type="Unauthorized PLC Access Attempt",
            protocol="SNMP/SCADA",
            xai_payload=xai,
        )
        inc_ids.add(inc.id)
        assert created == (i == 0)

    assert len(inc_ids) == 1
    inc = db.get(Incident, next(iter(inc_ids)))
    assert inc is not None
    assert inc.hit_count == 4
    assert inc.peak_score == pytest.approx(3.8)
    assert inc.severity == "CRITICAL"

    # Valid triage workflow + audit trail
    inc = transition_incident(db, inc.id, new_status="INVESTIGATING", analyst_notes="Checking PLC logs", actor="alice", role="analyst")
    assert inc.status == "INVESTIGATING"
    inc = transition_incident(db, inc.id, new_status="RESOLVED", analyst_notes="Blocked rogue IP", actor="alice", role="analyst")
    assert inc.status == "RESOLVED"

    # Invalid direct jump RESOLVED -> OPEN is rejected
    with pytest.raises(ValueError):
        transition_incident(db, inc.id, new_status="OPEN", actor="alice", role="analyst")

    audit_count = db.scalar(select(func.count()).select_from(AuditLog))
    assert audit_count == 2
    db.close()


def test_cef_formatter_escapes_special_characters(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    inc = Incident(
        id=42,
        status="OPEN",
        severity="CRITICAL",
        model="gdn",
        attack_type="Modbus|Write=Attack",
        protocol="MODBUS",
        affected_device_name="PLC\\1=Main",
        affected_zone="Zone-L1",
        mitre_id="T0855",
        peak_score=4.25,
        threshold=1.5,
        hit_count=3,
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    cef = format_incident_cef(inc, device_ip="192.168.41.10")
    assert cef.startswith("CEF:0|SCADA-OT-SIEM|OT-Anomaly-Engine|1.0|T0855|Modbus\\|Write=Attack|10|")
    assert "dhost=PLC\\\\1\\=Main" in cef
    assert "dst=192.168.41.10" in cef
    assert "cnt=3" in cef
    db.close()
