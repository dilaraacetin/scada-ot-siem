"""False-positive signature suppression and IEC 62443 Zone/Device maintenance mute rules."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.time import utc_now
from app.repositories.models import SuppressionRule
from app.repositories.store import record_audit

VALID_RULE_TYPES: frozenset[str] = frozenset({"fp_signature", "maintenance_zone", "maintenance_device"})


def create_suppression_rule(
    db: Session,
    *,
    rule_type: str,
    duration_minutes: int = 60,
    device_id: int | None = None,
    zone: str | None = None,
    feature: str | None = None,
    attack_type: str | None = None,
    reason: str = "",
    actor: str = "analyst",
    role: str = "analyst",
    now: datetime | None = None,
) -> SuppressionRule:
    if rule_type not in VALID_RULE_TYPES:
        raise ValueError(f"Invalid rule_type '{rule_type}'. Allowed: {sorted(VALID_RULE_TYPES)}")
    if rule_type == "maintenance_zone" and not zone:
        raise ValueError("zone is required for maintenance_zone rule")
    if rule_type == "maintenance_device" and device_id is None:
        raise ValueError("device_id is required for maintenance_device rule")

    ts = now or utc_now()
    rule = SuppressionRule(
        rule_type=rule_type,
        device_id=device_id,
        zone=zone,
        feature=feature,
        attack_type=attack_type,
        reason=reason.strip() or f"{rule_type} active for {duration_minutes}m",
        created_by=actor,
        created_at=ts,
        expires_at=ts + timedelta(minutes=max(1, min(int(duration_minutes), 1440))),
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    record_audit(
        db,
        actor=actor,
        role=role,
        action="SUPPRESSION_CREATE",
        target=f"rule:{rule.id}",
        detail=f"type={rule_type},zone={zone or '-'},dev={device_id or '-'},mins={duration_minutes}",
    )
    return rule


def list_active_rules(db: Session, now: datetime | None = None) -> list[SuppressionRule]:
    ts = now or utc_now()
    return list(
        db.scalars(
            select(SuppressionRule)
            .where(SuppressionRule.expires_at > ts)
            .order_by(desc(SuppressionRule.id))
        ).all()
    )


def delete_suppression_rule(
    db: Session,
    rule_id: int,
    *,
    actor: str = "analyst",
    role: str = "analyst",
) -> bool:
    rule = db.get(SuppressionRule, rule_id)
    if rule is None:
        return False
    db.delete(rule)
    db.commit()
    record_audit(db, actor=actor, role=role, action="SUPPRESSION_DELETE", target=f"rule:{rule_id}")
    return True


def find_matching_suppression(
    db: Session,
    *,
    device_id: int | None,
    zone: str | None,
    feature: str | None,
    attack_type: str | None,
    now: datetime | None = None,
) -> SuppressionRule | None:
    """Return the first active maintenance mute or FP signature rule matching this alert."""
    rules = list_active_rules(db, now=now)
    for r in rules:
        if r.rule_type == "maintenance_zone" and zone and r.zone == zone:
            return r
        if r.rule_type == "maintenance_device" and device_id is not None and r.device_id == device_id:
            return r
        if r.rule_type == "fp_signature":
            dev_ok = r.device_id is None or r.device_id == device_id
            feat_ok = not r.feature or r.feature == feature
            atk_ok = not r.attack_type or r.attack_type == attack_type
            if dev_ok and feat_ok and atk_ok:
                return r
    return None


def serialize_rule(r: SuppressionRule, now: datetime | None = None) -> dict[str, Any]:
    ts = now or utc_now()
    remaining_min = max(0, int((r.expires_at - ts).total_seconds() // 60))
    return {
        "id": r.id,
        "rule_type": r.rule_type,
        "device_id": r.device_id,
        "zone": r.zone,
        "feature": r.feature,
        "attack_type": r.attack_type,
        "reason": r.reason,
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat(),
        "expires_at": r.expires_at.isoformat(),
        "remaining_minutes": remaining_min,
    }
