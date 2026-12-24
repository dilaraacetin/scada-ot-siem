"""Anomaly detection status, recent scores, calibration, config, reset, and attack simulation."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import delete, desc, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, serialize_score
from app.collectors.attack_scenarios import ATTACK_SCENARIOS
from app.core.config import settings
from app.core.security import Principal, require_admin, require_analyst
from app.domain.schemas import CalibrateRequest, ConfigUpdateRequest, SimulateAttackRequest
from app.ml.calibration import calculate_threshold
from app.ml.constants import SELECTABLE_MODELS
from app.repositories.models import (
    AnomalyScoreRecord,
    Incident,
    PingTelemetry,
    SnmpTelemetry,
    SyslogTelemetry,
)
from app.repositories.store import get_config, get_threshold, record_audit, set_config
from app.services.cef_exporter import validate_webhook_url

router = APIRouter(prefix="/anomaly", tags=["anomaly"])


@router.get("/status")
def anomaly_status(
    request: Request,
    model: str | None = Query(default=None),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    active = get_config(db, "active_model", settings.active_model) or settings.active_model
    target = (model or active).lower()
    if target not in SELECTABLE_MODELS:
        raise HTTPException(status_code=400, detail=f"Invalid model: {target}")
    total_scores = (
        db.scalar(
            select(func.count()).select_from(AnomalyScoreRecord).where(AnomalyScoreRecord.model == target)
        )
        or 0
    )
    last_score_at = db.scalar(
        select(func.max(AnomalyScoreRecord.wall_timestamp)).where(AnomalyScoreRecord.model == target)
    )
    open_incidents = (
        db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.status.in_(("OPEN", "INVESTIGATING")))
        )
        or 0
    )
    return {
        "active_model": active,
        "requested_model": target,
        "available_models": request.app.state.registry.available_models(),
        "threshold": get_threshold(db, target),
        "calibration_mode": get_config(db, "calibration_mode", "1") == "1",
        "project_mode": get_config(db, "project_mode", settings.project_mode) or "remote",
        "total_scores": int(total_scores),
        "last_score_at": last_score_at.isoformat() if last_score_at else None,
        "auto_calibration_target": settings.auto_calibration_min_scores,
        "open_incidents": int(open_incidents),
        "webhook_url": get_config(db, "webhook_url", settings.webhook_url) or "",
        "attack_scenarios": [s.attack_type for s in ATTACK_SCENARIOS],
    }


@router.get("/recent")
def anomaly_recent(
    model: str | None = Query(default=None),
    limit: int = Query(default=120, ge=1, le=1000),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    target = (model or get_config(db, "active_model", settings.active_model) or settings.active_model).lower()
    if target not in SELECTABLE_MODELS:
        raise HTTPException(status_code=400, detail=f"Invalid model: {target}")
    rows = db.scalars(
        select(AnomalyScoreRecord)
        .where(AnomalyScoreRecord.model == target)
        .order_by(desc(AnomalyScoreRecord.id))
        .limit(limit)
    ).all()
    return [serialize_score(r) for r in reversed(rows)]


@router.post("/config")
def update_config(
    body: ConfigUpdateRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.webhook_url is not None and body.webhook_url.strip():
        ok, reason = validate_webhook_url(
            body.webhook_url, allow_private=settings.allow_private_webhooks
        )
        if not ok:
            raise HTTPException(status_code=400, detail=reason)

    updated: list[str] = []
    if body.active_model is not None:
        set_config(db, "active_model", body.active_model)
        updated.append("active_model")
        if body.calibration_mode is None:
            has_thr = get_threshold(db, body.active_model) is not None
            set_config(db, "calibration_mode", "0" if has_thr else "1")
            updated.append("calibration_mode")
    if body.project_mode is not None:
        set_config(db, "project_mode", body.project_mode)
        updated.append("project_mode")
    if body.calibration_mode is not None:
        set_config(db, "calibration_mode", "1" if body.calibration_mode else "0")
        updated.append("calibration_mode")
    if body.threshold is not None:
        target = body.active_model or get_config(db, "active_model", settings.active_model) or settings.active_model
        set_config(db, f"threshold_{target}", body.threshold)
        updated.append(f"threshold_{target}")
    if body.webhook_url is not None:
        set_config(db, "webhook_url", body.webhook_url.strip())
        updated.append("webhook_url")

    request.app.state.detection.reset_filters()
    record_audit(db, user.actor, user.role, "CONFIG_UPDATE", detail=",".join(updated))
    return {"ok": True, "updated": updated}


@router.post("/calibrate")
def calibrate_model(
    body: CalibrateRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.execute(
        select(AnomalyScoreRecord.score, AnomalyScoreRecord.ground_truth)
        .where(AnomalyScoreRecord.model == body.model)
        .order_by(desc(AnomalyScoreRecord.id))
        .limit(3000)
    ).all()
    if len(rows) < 30:
        raise HTTPException(
            status_code=400,
            detail=f"At least 30 baseline windows are required before calibrating (currently {len(rows)}).",
        )

    scores = [float(s) for s, _ in reversed(rows)]
    normal_mask = [not bool(gt) for _, gt in reversed(rows)]
    res = calculate_threshold(scores, pct=body.pct, method=body.method, is_normal_mask=normal_mask)
    if res is None:
        raise HTTPException(status_code=400, detail="Unable to compute threshold from scores")

    if body.apply:
        set_config(db, f"threshold_{body.model}", res["suggested_threshold"])
        set_config(db, "calibration_mode", "0")
        set_config(db, "active_model", body.model)
        request.app.state.detection.reset_filters()
        record_audit(
            db,
            user.actor,
            user.role,
            "CALIBRATE_APPLY",
            target=f"model:{body.model}",
            detail=f"threshold={res['suggested_threshold']:.4f},method={body.method}",
        )
    res["model"] = body.model
    res["applied"] = body.apply
    return res


@router.post("/reset")
def reset_state(
    request: Request,
    include_telemetry: bool = Query(default=True),
    user: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    deleted = {
        "anomaly_scores": int(db.execute(delete(AnomalyScoreRecord)).rowcount or 0),
        "incidents": int(db.execute(delete(Incident)).rowcount or 0),
    }
    if include_telemetry:
        deleted["snmp_telemetry"] = int(db.execute(delete(SnmpTelemetry)).rowcount or 0)
        deleted["ping_telemetry"] = int(db.execute(delete(PingTelemetry)).rowcount or 0)
        deleted["syslog_telemetry"] = int(db.execute(delete(SyslogTelemetry)).rowcount or 0)
    db.commit()

    set_config(db, "calibration_mode", "1")
    for m in SELECTABLE_MODELS:
        set_config(db, f"threshold_{m}", "")
    request.app.state.collector.reset_simulation()
    record_audit(db, user.actor, user.role, "RESET_STATE", detail=json.dumps(deleted))
    return {"ok": True, "deleted": deleted, "recalibrating": True}


@router.post("/simulate")
def simulate_attack(
    body: SimulateAttackRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if get_config(db, "calibration_mode", "1") == "1":
        raise HTTPException(
            status_code=409,
            detail="Attack simulation is locked while baseline calibration is active to prevent contaminating normal data.",
        )
    try:
        results = request.app.state.collector.trigger_simulated_attack(
            db,
            attack_type=body.attack_type,
            severity=body.severity,
            duration=body.duration,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        user.actor,
        user.role,
        "SIMULATE_ATTACK",
        target=body.attack_type,
        detail=f"severity={body.severity},duration={body.duration}",
    )
    return {"ok": True, "count": len(results), "results": results}
