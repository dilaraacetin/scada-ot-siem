"""SIEM Incident correlation engine and triage state machine with audit logging."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.time import utc_now
from app.domain.mitre_ics import lookup_mitre
from app.repositories.models import Device, Incident
from app.repositories.store import record_audit
from app.services.cef_exporter import format_incident_cef

VALID_STATUSES: frozenset[str] = frozenset({"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"})

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "OPEN": frozenset({"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}),
    "INVESTIGATING": frozenset({"INVESTIGATING", "OPEN", "RESOLVED", "FALSE_POSITIVE"}),
    "RESOLVED": frozenset({"RESOLVED", "INVESTIGATING"}),
    "FALSE_POSITIVE": frozenset({"FALSE_POSITIVE", "INVESTIGATING"}),
}

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def correlate_or_create_incident(
    db: Session,
    *,
    model: str,
    timestamp: datetime,
    score: float,
    threshold: float | None,
    severity: str,
    attack_type: str,
    protocol: str,
    xai_payload: dict[str, Any],
    correlation_window_minutes: int = 10,
    is_simulated: bool = False,
    detection_source: str = "ML",
) -> tuple[Incident, bool]:
    """Correlate an alert into an active Incident or open a new one.

    Returns ``(incident, created_new)``.
    """
    cutoff = timestamp - timedelta(minutes=correlation_window_minutes)
    mitre = lookup_mitre(attack_type)
    dev_id = xai_payload.get("primary_device_id")
    dev_name = str(xai_payload.get("primary_device_name") or "")
    zone = str(xai_payload.get("primary_zone") or "")

    stmt = select(Incident).where(
        Incident.model == model,
        Incident.status.in_(("OPEN", "INVESTIGATING")),
        Incident.is_simulated.is_(is_simulated),
        Incident.last_seen >= cutoff,
    )
    if dev_id is not None:
        stmt = stmt.where(Incident.affected_device_id == int(dev_id))
    elif zone:
        stmt = stmt.where(Incident.affected_zone == zone)

    active = db.scalar(stmt.order_by(desc(Incident.last_seen)).limit(1))

    dev_ip = ""
    if dev_id is not None:
        dev = db.get(Device, int(dev_id))
        if dev is not None:
            dev_ip = dev.ip_address

    if active is not None:
        active.hit_count += 1
        active.last_seen = max(active.last_seen, timestamp)
        active.updated_at = utc_now()
        if score > active.peak_score:
            active.peak_score = score
            active.xai_json = json.dumps(xai_payload, ensure_ascii=False)
            # Keep title & MITRE aligned with peak-score XAI attribution so headline matches root cause
            if attack_type and attack_type != "Unclassified OT Anomaly":
                active.attack_type = attack_type
                active.protocol = protocol
                active.mitre_id = mitre.technique_id
                active.mitre_name = mitre.technique_name
                active.mitre_tactic = mitre.tactic
        if _SEVERITY_RANK.get(severity.upper(), 0) > _SEVERITY_RANK.get(active.severity.upper(), 0):
            active.severity = severity.upper()
        if detection_source == "CONDUIT":
            active.detection_source = "CONDUIT"
        elif detection_source == "HYBRID" or (
            active.detection_source != detection_source and active.detection_source != "CONDUIT"
        ):
            active.detection_source = "HYBRID"
        if active.attack_type == "Unclassified OT Anomaly" and attack_type != "Unclassified OT Anomaly":
            active.attack_type = attack_type
            active.protocol = protocol
            active.mitre_id = mitre.technique_id
            active.mitre_name = mitre.technique_name
            active.mitre_tactic = mitre.tactic
        active.cef_payload = format_incident_cef(active, device_ip=dev_ip)
        db.commit()
        db.refresh(active)
        return active, False

    inc = Incident(
        status="OPEN",
        severity=severity.upper(),
        model=model,
        attack_type=attack_type,
        protocol=protocol,
        affected_device_id=int(dev_id) if dev_id is not None else None,
        affected_device_name=dev_name,
        affected_zone=zone,
        mitre_id=mitre.technique_id,
        mitre_name=mitre.technique_name,
        mitre_tactic=mitre.tactic,
        peak_score=score,
        threshold=threshold,
        hit_count=1,
        first_seen=timestamp,
        last_seen=timestamp,
        updated_at=utc_now(),
        is_simulated=is_simulated,
        detection_source=detection_source,
        xai_json=json.dumps(xai_payload, ensure_ascii=False),
    )
    db.add(inc)
    db.flush()
    inc.cef_payload = format_incident_cef(inc, device_ip=dev_ip)
    db.commit()
    db.refresh(inc)
    return inc, True


def transition_incident(
    db: Session,
    incident_id: int,
    *,
    new_status: str | None = None,
    analyst_notes: str | None = None,
    actor: str = "analyst",
    role: str = "analyst",
    allow_undo: bool = False,
) -> Incident:
    """Validate and apply an incident triage transition with mandatory audit trail."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise LookupError(f"Incident {incident_id} not found")

    changes: list[str] = []
    if new_status is not None:
        target = new_status.strip().upper()
        if target not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{target}'. Allowed: {sorted(VALID_STATUSES)}")
        allowed = ALLOWED_TRANSITIONS.get(inc.status, frozenset())
        if not allow_undo and target not in allowed:
            raise ValueError(f"Transition {inc.status} -> {target} is not allowed")
        if target != inc.status:
            changes.append(f"status:{inc.status}->{target}")
            inc.status = target

    if analyst_notes is not None:
        inc.analyst_notes = analyst_notes.strip()
        changes.append("notes_updated")

    inc.updated_at = utc_now()
    db.commit()
    db.refresh(inc)

    record_audit(
        db,
        actor=actor,
        role=role,
        action="INCIDENT_UNDO" if allow_undo else "INCIDENT_TRIAGE",
        target=f"incident:{inc.id}",
        detail=", ".join(changes) or "no_change",
    )
    return inc
