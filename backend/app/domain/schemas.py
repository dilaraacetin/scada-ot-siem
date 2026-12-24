"""Strict Pydantic v2 request/response contracts for the FastAPI REST API."""

from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field, field_validator

ModelName = Literal["gdn", "tranad", "lstmae", "anomtrans", "ensemble"]
ProjectMode = Literal["remote", "lab"]
IncidentStatus = Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
CalibrationMethod = Literal["robust_percentile", "pot"]
SuppressionRuleType = Literal["fp_signature", "maintenance_zone", "maintenance_device"]


class ConfigUpdateRequest(BaseModel):
    active_model: ModelName | None = None
    project_mode: ProjectMode | None = None
    calibration_mode: bool | None = None
    threshold: float | None = Field(default=None, ge=0.0)
    webhook_url: str | None = Field(default=None, max_length=512)


class CalibrateRequest(BaseModel):
    model: ModelName = "gdn"
    pct: float = Field(default=99.5, ge=90.0, le=99.99)
    method: CalibrationMethod = "robust_percentile"
    apply: bool = False


class SimulateAttackRequest(BaseModel):
    attack_type: str = "Modbus Write Command Anomaly"
    severity: float = Field(default=1.0, ge=0.05, le=2.0)
    duration: int = Field(default=2, ge=1, le=5)


class IncidentTriageRequest(BaseModel):
    status: IncidentStatus | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    suppress_minutes: int = Field(default=0, ge=0, le=1440)


class SuppressionCreateRequest(BaseModel):
    rule_type: SuppressionRuleType
    duration_minutes: int = Field(default=60, ge=1, le=1440)
    device_id: int | None = None
    zone: str | None = Field(default=None, max_length=64)
    feature: str | None = Field(default=None, max_length=64)
    attack_type: str | None = Field(default=None, max_length=128)
    reason: str = Field(default="", max_length=300)


class BulkIncidentTriageRequest(BaseModel):
    incident_ids: list[int] = Field(min_length=1, max_length=200)
    status: IncidentStatus
    analyst_notes: str | None = Field(default=None, max_length=2000)
    undo: bool = False
    restore_map: dict[int, IncidentStatus] | None = None


class DeviceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    ip_address: str = Field(min_length=7, max_length=64)
    device_type: Literal["plc", "switch", "hmi", "firewall", "server"] = "plc"
    station_name: str = Field(default="", max_length=64)
    zone: str = Field(default="Zone-L1-Field", max_length=64)
    conduit: str = Field(default="Conduit-Default", max_length=64)
    security_level: Literal["SL-1", "SL-2", "SL-3", "SL-4"] = "SL-2"
    criticality: Literal["low", "medium", "high", "critical"] = "high"
    snmp_version: Literal["1", "2c"] = "2c"
    community: str = Field(default="public", max_length=64)

    @field_validator("ip_address")
    @classmethod
    def _validate_ipv4(cls, value: str) -> str:
        cleaned = value.strip()
        try:
            ipaddress.IPv4Address(cleaned)
        except ValueError as exc:
            raise ValueError("ip_address must be a valid IPv4 address") from exc
        return cleaned
