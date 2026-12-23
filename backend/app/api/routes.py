"""FastAPI REST & WebSocket routers for OT-SIEM (devices, anomaly, incidents, evaluation, audit)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import PlainTextResponse
from sqlalchemy import delete, desc, func, select
from sqlalchemy.orm import Session

from app.collectors.attack_scenarios import ATTACK_SCENARIOS
from app.core.config import settings
from app.core.security import Principal, require_admin, require_analyst, resolve_principal
from app.domain.schemas import (
    BulkIncidentTriageRequest,
    CalibrateRequest,
    ConfigUpdateRequest,
    DeviceCreateRequest,
    IncidentTriageRequest,
    SimulateAttackRequest,
    SuppressionCreateRequest,
)
from app.domain.vulnerabilities import match_device_advisories
from app.ml.calibration import calculate_threshold
from app.ml.constants import SELECTABLE_MODELS
from app.ml.evaluation import evaluate
from app.repositories.models import (
    AnomalyScoreRecord,
    AuditLog,
    Device,
    Incident,
    PingTelemetry,
    SnmpTelemetry,
    SyslogTelemetry,
)
from app.repositories.store import (
    get_config,
    get_threshold,
    record_audit,
    set_config,
)
from app.services.incident_service import transition_incident
from app.services.rule_engine import list_conduit_policies
from app.services.suppression_service import (
    create_suppression_rule,
    delete_suppression_rule,
    list_active_rules,
    serialize_rule,
)

router = APIRouter(prefix="/api/v1")


def _get_db(request: Request):
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def _serialize_incident(inc: Incident) -> dict[str, Any]:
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


def _serialize_score(row: AnomalyScoreRecord) -> dict[str, Any]:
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


# ------------------------------------------------------------------ Health
@router.get("/health", tags=["system"])
def health(request: Request, db: Session = Depends(_get_db)) -> dict[str, Any]:
    reg = request.app.state.registry
    active = get_config(db, "active_model", settings.active_model) or "gdn"
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "active_model": active,
        "loaded_models": reg.available_models(),
        "mode": get_config(db, "project_mode", settings.project_mode) or "remote",
    }


# ------------------------------------------------------------------ Devices & Syslog
@router.get("/devices", tags=["assets"])
def list_devices(
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(Device).where(Device.is_active.is_(True)).order_by(Device.id)).all()
    out: list[dict[str, Any]] = []
    for d in rows:
        advisories = match_device_advisories(d.name, d.firmware_version)
        critical_cves = sum(1 for a in advisories if a["severity"] == "CRITICAL")
        out.append(
            {
                "id": d.id,
                "name": d.name,
                "ip_address": d.ip_address,
                "device_type": d.device_type,
                "station_name": d.station_name,
                "zone": d.zone,
                "conduit": d.conduit,
                "security_level": d.security_level,
                "criticality": d.criticality,
                "vendor": d.vendor,
                "firmware_version": d.firmware_version,
                "advisories": advisories,
                "critical_cve_count": critical_cves,
                "is_reachable": d.is_reachable,
                "last_latency_ms": d.last_latency_ms,
            }
        )
    return out


@router.get("/policies/conduits", tags=["assets"])
def get_conduit_policies(
    _user: Principal = Depends(require_analyst),
) -> list[dict[str, str]]:
    """Return the active IEC 62443 zone-to-zone conduit communication policy matrix."""
    return list_conduit_policies()


@router.post("/devices", status_code=status.HTTP_201_CREATED, tags=["assets"])
def create_device(
    body: DeviceCreateRequest,
    user: Principal = Depends(require_admin),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    exists = db.scalar(select(Device).where(Device.ip_address == body.ip_address))
    if exists is not None:
        raise HTTPException(status_code=409, detail="Device with this IP already exists")
    dev = Device(**body.model_dump())
    db.add(dev)
    db.commit()
    db.refresh(dev)
    record_audit(db, user.actor, user.role, "DEVICE_CREATE", target=f"device:{dev.id}", detail=dev.ip_address)
    return {"id": dev.id, "name": dev.name, "ip_address": dev.ip_address, "zone": dev.zone}


@router.get("/syslog", tags=["assets"])
def recent_syslog(
    limit: int = Query(default=50, ge=1, le=500),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(SyslogTelemetry).order_by(desc(SyslogTelemetry.id)).limit(limit)).all()
    return [
        {
            "id": r.id,
            "device_id": r.device_id,
            "timestamp": r.timestamp.isoformat(),
            "source_ip": r.source_ip,
            "facility": r.facility,
            "severity": r.severity,
            "message": r.message,
        }
        for r in rows
    ]


# ------------------------------------------------------------------ Anomaly & Calibration
@router.get("/anomaly/status", tags=["anomaly"])
def anomaly_status(
    request: Request,
    model: str | None = Query(default=None),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    active = get_config(db, "active_model", settings.active_model) or "gdn"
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


@router.get("/anomaly/recent", tags=["anomaly"])
def anomaly_recent(
    model: str | None = Query(default=None),
    limit: int = Query(default=120, ge=1, le=1000),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> list[dict[str, Any]]:
    target = (model or get_config(db, "active_model", settings.active_model) or "gdn").lower()
    if target not in SELECTABLE_MODELS:
        raise HTTPException(status_code=400, detail=f"Invalid model: {target}")
    rows = db.scalars(
        select(AnomalyScoreRecord)
        .where(AnomalyScoreRecord.model == target)
        .order_by(desc(AnomalyScoreRecord.id))
        .limit(limit)
    ).all()
    return [_serialize_score(r) for r in reversed(rows)]


@router.post("/anomaly/config", tags=["anomaly"])
def update_config(
    body: ConfigUpdateRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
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
        target = body.active_model or get_config(db, "active_model", settings.active_model) or "gdn"
        set_config(db, f"threshold_{target}", body.threshold)
        updated.append(f"threshold_{target}")
    if body.webhook_url is not None:
        set_config(db, "webhook_url", body.webhook_url)
        updated.append("webhook_url")

    request.app.state.detection.reset_filters()
    record_audit(db, user.actor, user.role, "CONFIG_UPDATE", detail=",".join(updated))
    return {"ok": True, "updated": updated}


@router.post("/anomaly/calibrate", tags=["anomaly"])
def calibrate_model(
    body: CalibrateRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(_get_db),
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


@router.post("/anomaly/reset", tags=["anomaly"])
def reset_state(
    request: Request,
    include_telemetry: bool = Query(default=True),
    user: Principal = Depends(require_admin),
    db: Session = Depends(_get_db),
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


@router.post("/anomaly/simulate", tags=["anomaly"])
def simulate_attack(
    body: SimulateAttackRequest,
    request: Request,
    user: Principal = Depends(require_admin),
    db: Session = Depends(_get_db),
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


# ------------------------------------------------------------------ Incidents & Triage
@router.get("/incidents", tags=["incidents"])
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    stmt = select(Incident)
    count_stmt = select(func.count()).select_from(Incident)
    if status_filter:
        st_up = status_filter.strip().upper()
        stmt = stmt.where(Incident.status == st_up)
        count_stmt = count_stmt.where(Incident.status == st_up)

    total = int(db.scalar(count_stmt) or 0)
    grouped = db.execute(
        select(Incident.status, func.count()).group_by(Incident.status)
    ).all()
    status_counts: dict[str, int] = {
        "ALL": 0,
        "OPEN": 0,
        "INVESTIGATING": 0,
        "RESOLVED": 0,
        "FALSE_POSITIVE": 0,
    }
    for st_name, cnt in grouped:
        c = int(cnt or 0)
        status_counts[str(st_name)] = c
        status_counts["ALL"] += c

    rows = db.scalars(stmt.order_by(desc(Incident.last_seen)).offset(offset).limit(limit)).all()
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "status_counts": status_counts,
        "items": [_serialize_incident(r) for r in rows],
    }


@router.post("/incidents/bulk-triage", tags=["incidents"])
def bulk_triage_incidents(
    body: BulkIncidentTriageRequest,
    request: Request,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    updated = 0
    skipped = 0
    previous_statuses: dict[str, str] = {}
    for inc_id in body.incident_ids:
        existing = db.get(Incident, inc_id)
        if existing is None:
            skipped += 1
            continue
        prev_st = existing.status
        target_st = body.restore_map.get(inc_id, body.status) if body.restore_map else body.status
        try:
            transition_incident(
                db,
                inc_id,
                new_status=target_st,
                analyst_notes=body.analyst_notes,
                actor=user.actor,
                role=user.role,
                allow_undo=body.undo,
            )
            previous_statuses[str(inc_id)] = prev_st
            updated += 1
        except (LookupError, ValueError):
            skipped += 1
    if updated > 0:
        request.app.state.ws_hub.broadcast_threadsafe(
            {"type": "incident_updated", "data": {"bulk_updated": updated, "status": body.status}}
        )
    return {
        "ok": True,
        "updated": updated,
        "skipped": skipped,
        "previous_statuses": previous_statuses,
    }


@router.get("/incidents/{incident_id}", tags=["incidents"])
def get_incident(
    incident_id: int,
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _serialize_incident(inc)


@router.patch("/incidents/{incident_id}", tags=["incidents"])
def triage_incident(
    incident_id: int,
    body: IncidentTriageRequest,
    request: Request,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    try:
        inc = transition_incident(
            db,
            incident_id,
            new_status=body.status,
            analyst_notes=body.analyst_notes,
            actor=user.actor,
            role=user.role,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    payload = _serialize_incident(inc)
    if body.status == "FALSE_POSITIVE" and body.suppress_minutes > 0:
        rule = create_suppression_rule(
            db,
            rule_type="fp_signature",
            duration_minutes=body.suppress_minutes,
            device_id=inc.affected_device_id,
            zone=inc.affected_zone or None,
            feature=None,
            attack_type=inc.attack_type,
            reason=f"Auto-suppressed from FP incident #{inc.id}",
            actor=user.actor,
            role=user.role,
        )
        payload["suppression_rule"] = serialize_rule(rule)

    request.app.state.ws_hub.broadcast_threadsafe({"type": "incident_updated", "data": payload})
    return payload


@router.get("/incidents/{incident_id}/cef", response_class=PlainTextResponse, tags=["incidents"])
def export_incident_cef(
    incident_id: int,
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> str:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc.cef_payload


@router.get("/suppressions", tags=["incidents"])
def get_suppressions(
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> list[dict[str, Any]]:
    return [serialize_rule(r) for r in list_active_rules(db)]


@router.post("/suppressions", status_code=status.HTTP_201_CREATED, tags=["incidents"])
def add_suppression(
    body: SuppressionCreateRequest,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    try:
        rule = create_suppression_rule(
            db,
            rule_type=body.rule_type,
            duration_minutes=body.duration_minutes,
            device_id=body.device_id,
            zone=body.zone,
            feature=body.feature,
            attack_type=body.attack_type,
            reason=body.reason,
            actor=user.actor,
            role=user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return serialize_rule(rule)


@router.delete("/suppressions/{rule_id}", tags=["incidents"])
def remove_suppression(
    rule_id: int,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    deleted = delete_suppression_rule(db, rule_id, actor=user.actor, role=user.role)
    if not deleted:
        raise HTTPException(status_code=404, detail="Suppression rule not found")
    return {"ok": True, "deleted_id": rule_id}


# ------------------------------------------------------------------ Evaluation & Audit
@router.get("/evaluation/benchmark", tags=["evaluation"])
def get_benchmark(
    model: str | None = Query(default=None),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> dict[str, Any]:
    bench_path = settings.artifacts_dir / "benchmark_summary.json"
    offline = json.loads(bench_path.read_text(encoding="utf-8")) if bench_path.exists() else None

    target = (model or get_config(db, "active_model", settings.active_model) or "gdn").lower()
    rows = db.execute(
        select(
            AnomalyScoreRecord.score,
            AnomalyScoreRecord.is_model_anomaly,
            AnomalyScoreRecord.ground_truth,
        )
        .where(
            AnomalyScoreRecord.model == target,
            AnomalyScoreRecord.calibration_mode.is_(False),
        )
        .order_by(AnomalyScoreRecord.id)
    ).all()

    online: dict[str, Any] | None = None
    if rows:
        y_score = [float(r[0]) for r in rows]
        y_pred = [bool(r[1]) for r in rows]
        y_true = [bool(r[2]) for r in rows]
        online = {"model": target, "metrics": evaluate(y_true, y_pred, y_score, tolerance=0)}

    return {"offline_benchmark": offline, "online_evaluation": online}


@router.get("/audit", tags=["system"])
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(_get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(AuditLog).order_by(desc(AuditLog.id)).limit(limit)).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat(),
            "actor": r.actor,
            "role": r.role,
            "action": r.action,
            "target": r.target,
            "detail": r.detail,
        }
        for r in rows
    ]


# ------------------------------------------------------------------ WebSocket Live Stream
ws_router = APIRouter()


@ws_router.websocket("/ws/live")
async def live_stream(websocket: WebSocket, api_key: str | None = Query(default=None)) -> None:
    header_key = websocket.headers.get("x-api-key")
    if resolve_principal(header_key or api_key) is None:
        await websocket.close(code=1008, reason="Unauthorized")
        return
    hub = websocket.app.state.ws_hub
    await hub.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "SCADA OT-SIEM live stream ready"})
        while True:
            # Keep connection alive; ignore client pings
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket)
    except Exception:
        hub.disconnect(websocket)
