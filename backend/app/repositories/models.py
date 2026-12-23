"""Indexed SQLAlchemy ORM models for OT telemetry, ML scores, SIEM incidents, and audit logs."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    device_type: Mapped[str] = mapped_column(String(32), default="plc")
    station_name: Mapped[str] = mapped_column(String(64), default="")
    # IEC 62443 context
    zone: Mapped[str] = mapped_column(String(64), default="Zone-L1-Field", index=True)
    conduit: Mapped[str] = mapped_column(String(64), default="Conduit-Default")
    security_level: Mapped[str] = mapped_column(String(16), default="SL-2")
    criticality: Mapped[str] = mapped_column(String(16), default="high")
    vendor: Mapped[str] = mapped_column(String(64), default="Siemens")
    firmware_version: Mapped[str] = mapped_column(String(32), default="")
    snmp_version: Mapped[str] = mapped_column(String(8), default="2c")
    community: Mapped[str] = mapped_column(String(64), default="public")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_reachable: Mapped[bool] = mapped_column(Boolean, default=True)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class SnmpTelemetry(Base):
    __tablename__ = "snmp_telemetry"
    __table_args__ = (Index("ix_snmp_ts_dev", "timestamp", "device_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(Integer, ForeignKey("devices.id"), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)

    # Raw cumulative counters (for accurate delta computation in lab mode)
    in_pkts_raw: Mapped[int] = mapped_column(Integer, default=0)
    getnexts_raw: Mapped[int] = mapped_column(Integer, default=0)
    setreq_raw: Mapped[int] = mapped_column(Integer, default=0)
    badcomm_raw: Mapped[int] = mapped_column(Integer, default=0)
    resp_raw: Mapped[int] = mapped_column(Integer, default=0)

    # Per-interval deltas consumed by ML
    in_pkts_delta: Mapped[int] = mapped_column(Integer, default=0)
    getnexts_delta: Mapped[int] = mapped_column(Integer, default=0)
    setreq_delta: Mapped[int] = mapped_column(Integer, default=0)
    badcomm_delta: Mapped[int] = mapped_column(Integer, default=0)
    resp_delta: Mapped[int] = mapped_column(Integer, default=0)


class PingTelemetry(Base):
    __tablename__ = "ping_telemetry"
    __table_args__ = (Index("ix_ping_ts_dev", "timestamp", "device_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(Integer, ForeignKey("devices.id"), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    is_reachable: Mapped[bool] = mapped_column(Boolean, default=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_loss: Mapped[int] = mapped_column(Integer, default=0)
    open_ports_count: Mapped[int] = mapped_column(Integer, default=1)
    open_ports_json: Mapped[str] = mapped_column(Text, default="[]")


class SyslogTelemetry(Base):
    __tablename__ = "syslog_telemetry"
    __table_args__ = (Index("ix_syslog_ts_dev", "timestamp", "device_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("devices.id"), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    facility: Mapped[str] = mapped_column(String(32), default="local0")
    severity: Mapped[str] = mapped_column(String(32), default="Informational")
    message: Mapped[str] = mapped_column(Text, default="")


class AnomalyScoreRecord(Base):
    __tablename__ = "anomaly_scores"
    __table_args__ = (Index("ix_scores_model_id", "model", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    data_timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    wall_timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    model: Mapped[str] = mapped_column(String(32), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_model_anomaly: Mapped[bool] = mapped_column(Boolean, default=False)
    alert_triggered: Mapped[bool] = mapped_column(Boolean, default=False)
    ground_truth: Mapped[bool] = mapped_column(Boolean, default=False)
    calibration_mode: Mapped[bool] = mapped_column(Boolean, default=True)
    risk_level: Mapped[str] = mapped_column(String(16), default="LOW")
    attack_type: Mapped[str] = mapped_column(String(128), default="-")
    mitre_id: Mapped[str] = mapped_column(String(32), default="N/A")
    xai_json: Mapped[str] = mapped_column(Text, default="{}")
    incident_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("incidents.id"), nullable=True)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_status_updated", "status", "updated_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="HIGH", nullable=False)
    model: Mapped[str] = mapped_column(String(32), nullable=False)
    attack_type: Mapped[str] = mapped_column(String(128), default="Unclassified OT Anomaly")
    protocol: Mapped[str] = mapped_column(String(32), default="OT")
    affected_device_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    affected_device_name: Mapped[str] = mapped_column(String(120), default="")
    affected_zone: Mapped[str] = mapped_column(String(64), default="")
    mitre_id: Mapped[str] = mapped_column(String(32), default="N/A")
    mitre_name: Mapped[str] = mapped_column(String(128), default="Unmapped")
    mitre_tactic: Mapped[str] = mapped_column(String(64), default="N/A")
    peak_score: Mapped[float] = mapped_column(Float, default=0.0)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    detection_source: Mapped[str] = mapped_column(String(16), default="ML", nullable=False)
    xai_json: Mapped[str] = mapped_column(Text, default="{}")
    cef_payload: Mapped[str] = mapped_column(Text, default="")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(128), default="")
    detail: Mapped[str] = mapped_column(Text, default="")


class AppConfig(Base):
    __tablename__ = "app_config"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False, default="")


class SuppressionRule(Base):
    """Timed FP signature suppression rules and IEC 62443 Zone/Device maintenance mutes."""

    __tablename__ = "suppression_rules"
    __table_args__ = (Index("ix_suppression_expires", "expires_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False)  # fp_signature | maintenance_zone | maintenance_device
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    zone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attack_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(64), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
