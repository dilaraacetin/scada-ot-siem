"""Shared FastAPI dependencies and response serializers."""

from __future__ import annotations

import json
from typing import Any

from fastapi import Request

from app.repositories.models import AnomalyScoreRecord, Incident


def get_db(request: Request):
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def serialize_incident(inc: Incident) -> dict[str, Any]:
    try:
        xai = json.loads(inc.xai_json) if inc.xai_json else {}
    except json.JSONDecodeError:
        xai = {}
    return {
        "id": inc.id,
        "status": inc.status,
        "severity": inc.severity,
        "model": inc.model,
        "attack_type": inc.attack_type,
        "protocol": inc.protocol,
        "affected_device_id": inc.affected_device_id,
        "affected_device_name": inc.affected_device_name,
        "affected_zone": inc.affected_zone,
        "mitre_id": inc.mitre_id,
        "mitre_name": inc.mitre_name,
        "mitre_tactic": inc.mitre_tactic,
        "peak_score": round(inc.peak_score, 6),
        "threshold": inc.threshold,
        "hit_count": inc.hit_count,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "updated_at": inc.updated_at.isoformat(),
        "analyst_notes": inc.analyst_notes,
        "is_simulated": bool(inc.is_simulated),
        "detection_source": inc.detection_source or "ML",
        "xai": xai,
        "cef": inc.cef_payload,
    }


def serialize_score(row: AnomalyScoreRecord) -> dict[str, Any]:
    try:
        xai = json.loads(row.xai_json) if row.xai_json else {}
    except json.JSONDecodeError:
        xai = {}
    return {
        "id": row.id,
        "data_timestamp": row.data_timestamp.isoformat(),
        "wall_timestamp": row.wall_timestamp.isoformat(),
        "model": row.model,
        "score": round(row.score, 6),
        "threshold": row.threshold,
        "is_model_anomaly": row.is_model_anomaly,
        "alert_triggered": row.alert_triggered,
        "ground_truth": row.ground_truth,
        "calibration_mode": row.calibration_mode,
        "risk_level": row.risk_level,
        "attack_type": row.attack_type,
        "mitre_id": row.mitre_id,
        "incident_id": row.incident_id,
        "xai": xai,
    }
