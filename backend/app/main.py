"""FastAPI application factory with lifespan management and dependency wiring."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import sessionmaker

from app.api.routes import router as api_router
from app.api.routes import ws_router
from app.api.ws import WebSocketHub
from app.collectors.runner import CollectorRunner
from app.collectors.syslog_listener import SyslogListener
from app.core.config import settings
from app.core.database import SessionLocal, build_engine, engine, init_db
from app.core.security import SecurityHeadersAndRateLimitMiddleware
from app.ml.registry import ModelRegistry
from app.repositories.store import seed_default_devices
from app.services.detection_service import DetectionService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)


def create_app(
    *,
    database_url: str | None = None,
    models_dir: str | Path | None = None,
    start_background: bool = True,
) -> FastAPI:
    """Build a configured FastAPI application instance (supports isolated test DBs)."""
    if database_url is not None:
        target_engine = build_engine(database_url)
        session_factory = sessionmaker(
            bind=target_engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
    else:
        target_engine = engine
        session_factory = SessionLocal

    init_db(target_engine)
    db = session_factory()
    try:
        seed_default_devices(db)
    finally:
        db.close()

    registry = ModelRegistry(models_dir or settings.models_dir)
    detection = DetectionService(registry)
    ws_hub = WebSocketHub()
    collector = CollectorRunner(
        session_factory=session_factory,
        detection_service=detection,
        on_event=ws_hub.broadcast_threadsafe,
    )
    syslog_listener = SyslogListener(session_factory=session_factory, port=settings.syslog_udp_port)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ws_hub.bind_loop(asyncio.get_running_loop())
        if start_background:
            collector.start()
            syslog_listener.start()
        try:
            yield
        finally:
            if start_background:
                collector.stop()
                syslog_listener.stop()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="OT/ICS-SCADA Anomaly Detection & Explainable AI SIEM API",
        lifespan=lifespan,
    )
    app.state.session_factory = session_factory
    app.state.registry = registry
    app.state.detection = detection
    app.state.ws_hub = ws_hub
    app.state.collector = collector

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    app.add_middleware(
        SecurityHeadersAndRateLimitMiddleware,
        rate_limit_per_minute=settings.rate_limit_per_minute,
    )

    app.include_router(api_router)
    app.include_router(ws_router)
    return app


app = create_app()
