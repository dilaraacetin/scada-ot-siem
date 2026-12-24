"""System health and immutable audit trail routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.core.security import Principal, require_analyst
from app.repositories.models import AuditLog
from app.repositories.store import get_config

router = APIRouter(tags=["system"])


@router.get("/health")
def health(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    reg = request.app.state.registry
    active = get_config(db, "active_model", settings.active_model) or settings.active_model
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "active_model": active,
        "loaded_models": reg.available_models(),
        "mode": get_config(db, "project_mode", settings.project_mode) or "remote",
    }


@router.get("/audit")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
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
