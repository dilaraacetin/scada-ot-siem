"""Offline benchmark artifacts and online evaluation routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.core.security import Principal, require_analyst
from app.ml.evaluation import evaluate
from app.repositories.models import AnomalyScoreRecord
from app.repositories.store import get_config

router = APIRouter(prefix="/evaluation", tags=["evaluation"])


@router.get("/benchmark")
def get_benchmark(
    model: str | None = Query(default=None),
    _user: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    bench_path = settings.artifacts_dir / "benchmark_summary.json"
    offline = json.loads(bench_path.read_text(encoding="utf-8")) if bench_path.exists() else None

    target = (model or get_config(db, "active_model", settings.active_model) or settings.active_model).lower()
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
