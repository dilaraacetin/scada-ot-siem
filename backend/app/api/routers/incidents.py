"""SIEM incidents, triage workflows, CEF export, and FP/maintenance suppression rules."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, serialize_incident
from app.core.security import Principal, require_analyst
from app.domain.schemas import (
    BulkIncidentTriageRequest,
    IncidentTriageRequest,
    SuppressionCreateRequest,
)
from app.repositories.models import Incident
from app.services.incident_service import transition_incident
from app.services.suppression_service import (
    create_suppression_rule,
    delete_suppression_rule,
    list_active_rules,
    serialize_rule,
)

router = APIRouter(tags=["incidents"])


@router.get("/incidents")
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Incident)
    count_stmt = select(func.count()).select_from(Incident)
    if status_filter:
        st_up = status_filter.strip().upper()
        stmt = stmt.where(Incident.status == st_up)
        count_stmt = count_stmt.where(Incident.status == st_up)

    total = int(db.scalar(count_stmt) or 0)
    grouped = db.execute(select(Incident.status, func.count()).group_by(Incident.status)).all()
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
        "items": [serialize_incident(r) for r in rows],
    }


@router.post("/incidents/bulk-triage")
def bulk_triage_incidents(
    body: BulkIncidentTriageRequest,
    request: Request,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: int,
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return serialize_incident(inc)


@router.patch("/incidents/{incident_id}")
def triage_incident(
    incident_id: int,
    body: IncidentTriageRequest,
    request: Request,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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

    payload = serialize_incident(inc)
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


@router.get("/incidents/{incident_id}/cef", response_class=PlainTextResponse)
def export_incident_cef(
    incident_id: int,
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> str:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc.cef_payload


@router.get("/suppressions")
def get_suppressions(
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return [serialize_rule(r) for r in list_active_rules(db)]


@router.post("/suppressions", status_code=status.HTTP_201_CREATED)
def add_suppression(
    body: SuppressionCreateRequest,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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


@router.delete("/suppressions/{rule_id}")
def remove_suppression(
    rule_id: int,
    user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    deleted = delete_suppression_rule(db, rule_id, actor=user.actor, role=user.role)
    if not deleted:
        raise HTTPException(status_code=404, detail="Suppression rule not found")
    return {"ok": True, "deleted_id": rule_id}
