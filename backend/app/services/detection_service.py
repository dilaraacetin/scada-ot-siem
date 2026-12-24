"""End-to-end detection orchestration: matrix -> inference -> XAI -> hysteresis -> incident -> export."""

from __future__ import annotations

import json
import threading
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.collectors.attack_scenarios import AttackScenario
from app.core.config import settings
from app.core.time import utc_now
from app.domain.mitre_ics import infer_attack_attribution, lookup_mitre
from app.ml.calibration import HysteresisAlertFilter, calculate_threshold
from app.ml.constants import ENSEMBLE_MEMBERS
from app.ml.registry import ModelRegistry
from app.ml.xai import build_xai_explanation
from app.repositories.models import AnomalyScoreRecord, Device
from app.repositories.store import (
    build_recent_raw_matrix,
    get_config,
    get_threshold,
    set_config,
)
from app.services.cef_exporter import dispatch_webhook_async
from app.services.incident_service import correlate_or_create_incident
from app.services.rule_engine import evaluate_hybrid_rules, serialize_rule_matches
from app.services.suppression_service import find_matching_suppression, serialize_rule


class DetectionService:
    """Thread-safe coordinator for scoring, auto-calibration, and incident creation."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry
        self._lock = threading.Lock()
        self._filters: dict[str, HysteresisAlertFilter] = {}

    def _get_filter(self, model: str) -> HysteresisAlertFilter:
        with self._lock:
            flt = self._filters.get(model)
            if flt is None:
                flt = HysteresisAlertFilter(
                    window=settings.hysteresis_window,
                    min_hits=settings.hysteresis_min_hits,
                )
                self._filters[model] = flt
            return flt

    def reset_filters(self) -> None:
        with self._lock:
            for flt in self._filters.values():
                flt.reset()

    def score_and_record(
        self,
        db: Session,
        *,
        model_name: str | None = None,
        active_scenario: AttackScenario | None = None,
        is_simulated: bool = False,
    ) -> dict[str, Any] | None:
        """Score the latest telemetry window, persist score + XAI, and correlate incidents."""
        model = (model_name or get_config(db, "active_model", settings.active_model) or "gdn").lower()
        req_win = self.registry.required_window(model)

        x_raw, grid = build_recent_raw_matrix(db, window_minutes=req_win, device_ids=self.registry.device_ids)
        if x_raw is None or grid is None or len(x_raw) < req_win:
            return None

        xn = self.registry.preprocessor.transform_matrix(x_raw)
        if model == "ensemble":
            member_thrs = {m: get_threshold(db, m) for m in ENSEMBLE_MEMBERS}
            inf = self.registry.score_ensemble(xn, member_thresholds=member_thrs)
        else:
            inf = self.registry.score_and_explain(model, xn)
        if inf is None:
            return None

        data_ts = grid[-1].to_pydatetime()
        cal_mode = get_config(db, "calibration_mode", "1") == "1"
        threshold = get_threshold(db, model)
        if model == "ensemble" and threshold is None and inf.extra.get("ensemble_has_member_thresholds"):
            # Normalized 2-of-3 ratio threshold is 1.0 when all member models are calibrated
            threshold = 1.0

        devices = db.scalars(select(Device)).all()
        devices_by_id = {d.id: d for d in devices}
        xai = build_xai_explanation(
            inf,
            self.registry.preprocessor,
            self.registry.channel_names,
            devices_by_id,
            threshold=threshold,
            raw_observed_row=x_raw[-1],
        )

        flt = self._get_filter(model)
        decision = flt.update(inf.score, threshold)
        is_model_anomaly = decision.raw_exceeded
        ml_alert_triggered = (not cal_mode) and decision.alert_triggered

        # Evaluate deterministic signature rules & IEC 62443 conduit isolation policies
        rule_matches = evaluate_hybrid_rules(x_raw[-1], self.registry.channel_names, devices_by_id)
        rule_alert_triggered = (not cal_mode) and len(rule_matches) > 0
        alert_triggered = ml_alert_triggered or rule_alert_triggered

        has_conduit_violation = any(r.category == "conduit" for r in rule_matches)
        if has_conduit_violation:
            detection_source = "CONDUIT"
        elif ml_alert_triggered and rule_alert_triggered:
            detection_source = "HYBRID"
        elif rule_alert_triggered:
            detection_source = "RULE"
        else:
            detection_source = "ML"

        ground_truth = active_scenario is not None

        if active_scenario is not None:
            attack_type = active_scenario.attack_type
            protocol = active_scenario.protocol
        elif rule_matches and (rule_alert_triggered or not ml_alert_triggered):
            attack_type = rule_matches[0].attack_type
            protocol = rule_matches[0].protocol
        elif alert_triggered or is_model_anomaly:
            feat_names = [f["feature"] for f in xai["top_features"][:3]]
            attack_type, protocol = infer_attack_attribution(feat_names)
        else:
            attack_type, protocol = "-", "-"

        # Elevate risk level if a higher-severity deterministic signature/conduit rule matched
        sev_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        effective_severity = xai["risk_level"]
        if rule_matches and sev_rank.get(rule_matches[0].severity, 0) > sev_rank.get(effective_severity, 0):
            effective_severity = rule_matches[0].severity
            xai["risk_level"] = effective_severity

        mitre = lookup_mitre(attack_type) if attack_type != "-" else lookup_mitre(None)
        xai["hysteresis_reason"] = decision.reason
        xai["is_simulated"] = is_simulated
        xai["detection_source"] = detection_source
        xai["matched_rules"] = serialize_rule_matches(rule_matches[:5])
        xai["attribution_source"] = (
            "scenario"
            if active_scenario is not None
            else ("hybrid_rule" if rule_matches else "feature_rule")
        )
        xai["mitre"] = {
            "id": mitre.technique_id,
            "name": mitre.technique_name,
            "tactic": mitre.tactic,
            "description": mitre.description,
            "recommended_actions": list(mitre.recommended_actions),
        }

        incident_id: int | None = None
        incident_payload: dict[str, Any] | None = None
        suppressed_rule = None
        if alert_triggered:
            primary_feat = xai["top_features"][0]["feature"] if xai.get("top_features") else None
            suppressed_rule = find_matching_suppression(
                db,
                device_id=xai.get("primary_device_id"),
                zone=xai.get("primary_zone"),
                feature=primary_feat,
                attack_type=attack_type,
            )
            if suppressed_rule is not None:
                alert_triggered = False
                xai["suppressed_by_rule"] = serialize_rule(suppressed_rule)
                xai["hysteresis_reason"] = f"suppressed:{suppressed_rule.rule_type}"

        wall_now = utc_now()
        if alert_triggered:
            inc, created = correlate_or_create_incident(
                db,
                model=model,
                timestamp=wall_now,
                score=inf.score,
                threshold=threshold,
                severity=effective_severity,
                attack_type=attack_type,
                protocol=protocol,
                xai_payload=xai,
                is_simulated=is_simulated,
                detection_source=detection_source,
            )
            incident_id = inc.id
            incident_payload = {
                "id": inc.id,
                "status": inc.status,
                "severity": inc.severity,
                "attack_type": inc.attack_type,
                "mitre_id": inc.mitre_id,
                "hit_count": inc.hit_count,
                "peak_score": inc.peak_score,
                "affected_device_name": inc.affected_device_name,
                "affected_zone": inc.affected_zone,
                "is_simulated": bool(inc.is_simulated),
                "detection_source": inc.detection_source,
                "cef": inc.cef_payload,
                "created": created,
            }
            webhook_url = get_config(db, "webhook_url", settings.webhook_url) or ""
            if created and webhook_url:
                dispatch_webhook_async(
                    webhook_url,
                    incident_payload,
                    allow_private=settings.allow_private_webhooks,
                )

        rec = AnomalyScoreRecord(
            data_timestamp=data_ts,
            wall_timestamp=wall_now,
            model=model,
            score=inf.score,
            threshold=threshold,
            is_model_anomaly=is_model_anomaly,
            alert_triggered=alert_triggered,
            ground_truth=ground_truth,
            calibration_mode=cal_mode,
            risk_level=xai["risk_level"],
            attack_type=attack_type,
            mitre_id=mitre.technique_id,
            xai_json=json.dumps(xai, ensure_ascii=False),
            incident_id=incident_id,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

        auto_cal_applied = False
        if cal_mode:
            auto_cal_applied = self.maybe_auto_calibrate(db, model)

        return {
            "id": rec.id,
            "data_timestamp": rec.data_timestamp.isoformat(),
            "model": model,
            "score": round(inf.score, 6),
            "threshold": threshold,
            "is_model_anomaly": is_model_anomaly,
            "alert_triggered": alert_triggered,
            "ground_truth": ground_truth,
            "calibration_mode": cal_mode and not auto_cal_applied,
            "risk_level": xai["risk_level"],
            "attack_type": attack_type,
            "mitre_id": mitre.technique_id,
            "incident_id": incident_id,
            "is_simulated": is_simulated,
            "incident": incident_payload,
            "xai": xai,
        }

    def maybe_auto_calibrate(self, db: Session, model: str) -> bool:
        """Auto-calibrate once enough clean normal baseline scores have accumulated."""
        rows = db.execute(
            select(AnomalyScoreRecord.score, AnomalyScoreRecord.ground_truth)
            .where(AnomalyScoreRecord.model == model)
            .order_by(desc(AnomalyScoreRecord.id))
            .limit(max(settings.auto_calibration_min_scores * 2, 400))
        ).all()
        normal_scores = [float(s) for s, gt in reversed(rows) if not gt]
        if len(normal_scores) < settings.auto_calibration_min_scores:
            return False
        res = calculate_threshold(normal_scores, pct=settings.calibration_percentile)
        if res is None:
            return False
        set_config(db, f"threshold_{model}", res["suggested_threshold"])
        set_config(db, "calibration_mode", "0")
        self.reset_filters()
        return True
