"""Root FastAPI router aggregating domain sub-routers under ``/api/v1`` and ``/ws/live``."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.routers import anomaly, assets, evaluation, incidents, system
from app.api.routers.stream import ws_router

router = APIRouter(prefix="/api/v1")
router.include_router(system.router)
router.include_router(assets.router)
router.include_router(anomaly.router)
router.include_router(incidents.router)
router.include_router(evaluation.router)

__all__ = ["router", "ws_router"]
