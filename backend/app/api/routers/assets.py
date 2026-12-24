"""OT asset inventory, firmware/CVE enrichment, IEC 62443 conduit policies, and syslog routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.security import Principal, require_admin, require_analyst
from app.domain.schemas import DeviceCreateRequest
from app.domain.vulnerabilities import match_device_advisories
from app.repositories.models import Device, SyslogTelemetry
from app.repositories.store import record_audit
from app.services.rule_engine import list_conduit_policies

router = APIRouter(tags=["assets"])


@router.get("/devices")
def list_devices(
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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


@router.get("/policies/conduits")
def get_conduit_policies(
    _user: Principal = Depends(require_analyst),
) -> list[dict[str, str]]:
    """Return the active IEC 62443 zone-to-zone conduit communication policy matrix."""
    return list_conduit_policies()


@router.post("/devices", status_code=status.HTTP_201_CREATED)
def create_device(
    body: DeviceCreateRequest,
    user: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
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


@router.get("/syslog")
def recent_syslog(
    limit: int = Query(default=50, ge=1, le=500),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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
