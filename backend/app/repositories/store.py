"""Repository helpers for devices, telemetry ingestion, matrix assembly, config, and retention."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import delete, desc, func, select
from sqlalchemy.orm import Session

from app.collectors.realistic_feeder import DeviceTickSample
from app.core.time import utc_now
from app.domain.vulnerabilities import default_vendor_and_firmware
from app.domain.zones import build_default_devices
from app.ml.constants import (
    ALERT_SYSLOG_SEVERITIES,
    BIN_FREQ,
    DEFAULT_DEVICE_IDS,
    FEATURES_PER_DEVICE,
    RATE_FEATURES,
)
from app.repositories.models import (
    AnomalyScoreRecord,
    AppConfig,
    AuditLog,
    Device,
    PingTelemetry,
    SnmpTelemetry,
    SyslogTelemetry,
)

UINT32_MAX = 2**32


def seed_default_devices(db: Session) -> int:
    """Seed the 28-device water SCADA topology if empty, and backfill firmware metadata."""
    existing = db.scalar(select(func.count()).select_from(Device)) or 0
    if existing > 0:
        # Backfill missing vendor/firmware_version on existing SQLite volumes
        rows = db.scalars(select(Device)).all()
        dirty = False
        for d in rows:
            if not d.firmware_version:
                vendor, fw = default_vendor_and_firmware(d.id, d.device_type, d.zone)
                d.vendor = vendor
                d.firmware_version = fw
                dirty = True
        if dirty:
            db.commit()
        return 0
    specs = build_default_devices()
    for s in specs:
        vendor, fw = default_vendor_and_firmware(s.id, s.device_type, s.zone)
        db.add(
            Device(
                id=s.id,
                name=s.name,
                ip_address=s.ip_address,
                device_type=s.device_type,
                station_name=s.station_name,
                zone=s.zone,
                conduit=s.conduit,
                security_level=s.security_level,
                criticality=s.criticality,
                vendor=vendor,
                firmware_version=fw,
                snmp_version=s.snmp_version,
                community=s.community,
            )
        )
    db.commit()
    return len(specs)


def get_config(db: Session, key: str, default: str | None = None) -> str | None:
    row = db.get(AppConfig, key)
    if row is None or row.value == "":
        return default
    return row.value


def set_config(db: Session, key: str, value: Any) -> None:
    val = "" if value is None else str(value)
    row = db.get(AppConfig, key)
    if row is None:
        db.add(AppConfig(key=key, value=val))
    else:
        row.value = val
    db.commit()


def get_threshold(db: Session, model: str) -> float | None:
    val = get_config(db, f"threshold_{model.lower()}")
    if val is None:
        return None
    try:
        return float(val)
    except ValueError:
        return None


def record_audit(
    db: Session,
    actor: str,
    role: str,
    action: str,
    target: str = "",
    detail: str = "",
) -> None:
    db.add(AuditLog(actor=actor, role=role, action=action, target=target, detail=detail))
    db.commit()


def _counter_delta(current: int, previous: int | None) -> int:
    """Compute non-negative SNMP counter delta with first-poll=0 and 32-bit wrap-around handling."""
    if previous is None:
        return 0
    diff = current - previous
    if diff >= 0:
        return diff
    # Handle genuine 32-bit counter wrap-around vs device reboot
    wrapped = (UINT32_MAX - previous) + current
    return wrapped if wrapped < 10_000_000 else 0


def save_snmp_counters(
    db: Session,
    device_id: int,
    timestamp: datetime,
    counters: dict[str, int],
) -> SnmpTelemetry:
    """Persist live cumulative SNMP counters with accurate cold-start delta=0."""
    prev = db.scalar(
        select(SnmpTelemetry)
        .where(SnmpTelemetry.device_id == device_id)
        .order_by(desc(SnmpTelemetry.id))
        .limit(1)
    )
    in_raw = int(counters.get("snmpInPkts", 0) or 0)
    gx_raw = int(counters.get("snmpInGetNexts", 0) or 0)
    set_raw = int(counters.get("snmpInSetRequests", 0) or 0)
    bad_raw = int(counters.get("snmpInBadCommunityNames", 0) or 0)
    resp_raw = int(counters.get("snmpOutGetResponses", 0) or 0)

    rec = SnmpTelemetry(
        device_id=device_id,
        timestamp=timestamp,
        in_pkts_raw=in_raw,
        getnexts_raw=gx_raw,
        setreq_raw=set_raw,
        badcomm_raw=bad_raw,
        resp_raw=resp_raw,
        in_pkts_delta=_counter_delta(in_raw, prev.in_pkts_raw if prev else None),
        getnexts_delta=_counter_delta(gx_raw, prev.getnexts_raw if prev else None),
        setreq_delta=_counter_delta(set_raw, prev.setreq_raw if prev else None),
        badcomm_delta=_counter_delta(bad_raw, prev.badcomm_raw if prev else None),
        resp_delta=_counter_delta(resp_raw, prev.resp_raw if prev else None),
    )
    db.add(rec)
    db.commit()
    return rec


def save_synthetic_samples(
    db: Session,
    samples: list[DeviceTickSample],
    syslog_message: str = "Routine operational notice",
    syslog_severity: str = "Warning",
) -> None:
    """Persist one tick of synthetic DeviceTickSample objects in a single transaction."""
    for s in samples:
        db.add(
            SnmpTelemetry(
                device_id=s.device_id,
                timestamp=s.timestamp,
                in_pkts_raw=s.snmp_inpkts,
                getnexts_raw=s.snmp_getnexts,
                setreq_raw=s.snmp_setreq,
                badcomm_raw=s.snmp_badcomm,
                resp_raw=s.snmp_resp,
                in_pkts_delta=s.snmp_inpkts,
                getnexts_delta=s.snmp_getnexts,
                setreq_delta=s.snmp_setreq,
                badcomm_delta=s.snmp_badcomm,
                resp_delta=s.snmp_resp,
            )
        )
        db.add(
            PingTelemetry(
                device_id=s.device_id,
                timestamp=s.timestamp,
                is_reachable=s.ping_loss < 100,
                latency_ms=s.latency_ms,
                packet_loss=s.ping_loss,
                open_ports_count=len(s.open_ports),
                open_ports_json=json.dumps(s.open_ports),
            )
        )
        for _ in range(s.syslog_warn_count):
            db.add(
                SyslogTelemetry(
                    device_id=s.device_id,
                    timestamp=s.timestamp,
                    source_ip="",
                    facility="local0",
                    severity=syslog_severity,
                    message=syslog_message,
                )
            )
    db.commit()


def save_ping_result(
    db: Session,
    device_id: int,
    timestamp: datetime,
    is_reachable: bool,
    latency_ms: float | None,
    packet_loss: int,
    open_ports: list[dict[str, Any]] | None = None,
) -> PingTelemetry:
    ports = open_ports or []
    rec = PingTelemetry(
        device_id=device_id,
        timestamp=timestamp,
        is_reachable=is_reachable,
        latency_ms=latency_ms,
        packet_loss=packet_loss,
        open_ports_count=len(ports),
        open_ports_json=json.dumps(ports),
    )
    db.add(rec)
    dev = db.get(Device, device_id)
    if dev is not None:
        dev.is_reachable = is_reachable
        dev.last_latency_ms = latency_ms
    db.commit()
    return rec


def save_syslog_event(
    db: Session,
    timestamp: datetime,
    source_ip: str,
    facility: str,
    severity: str,
    message: str,
    device_id: int | None = None,
) -> SyslogTelemetry:
    if device_id is None and source_ip:
        dev = db.scalar(select(Device).where(Device.ip_address == source_ip))
        if dev is not None:
            device_id = dev.id
    rec = SyslogTelemetry(
        device_id=device_id,
        timestamp=timestamp,
        source_ip=source_ip,
        facility=facility,
        severity=severity,
        message=message,
    )
    db.add(rec)
    db.commit()
    return rec


def _device_frame(
    snmp_df: pd.DataFrame,
    ping_df: pd.DataFrame,
    syslog_df: pd.DataFrame,
    device_id: int,
    grid: pd.DatetimeIndex,
) -> pd.DataFrame:
    out = pd.DataFrame(index=grid)

    if not snmp_df.empty:
        s = snmp_df[snmp_df["device_id"] == device_id].copy()
        if not s.empty:
            s = s.set_index("timestamp").sort_index()
            resp_ratio = (s["resp_delta"] / s["in_pkts_delta"].replace(0, np.nan)).fillna(1.0)
            out["snmp_inpkts"] = s["in_pkts_delta"].resample(BIN_FREQ).mean()
            out["snmp_getnexts"] = s["getnexts_delta"].resample(BIN_FREQ).mean()
            out["snmp_resp_ratio"] = resp_ratio.resample(BIN_FREQ).mean()
            out["snmp_setreq"] = s["setreq_delta"].resample(BIN_FREQ).sum()
            out["snmp_badcomm"] = s["badcomm_delta"].resample(BIN_FREQ).sum()

    if not ping_df.empty:
        p = ping_df[ping_df["device_id"] == device_id].copy()
        if not p.empty:
            p = p.set_index("timestamp").sort_index()
            out["ping_loss"] = p["packet_loss"].resample(BIN_FREQ).mean()
            out["ping_ports"] = p["open_ports_count"].resample(BIN_FREQ).mean()

    if not syslog_df.empty:
        y = syslog_df[syslog_df["device_id"] == device_id].copy()
        if not y.empty:
            y = y.set_index("timestamp").sort_index()
            # FIX P0: include Warning, Error, Critical, Alert, Emergency (not just Warning!)
            is_alert = y["severity"].isin(ALERT_SYSLOG_SEVERITIES).astype(int)
            out["syslog_warn"] = is_alert.resample(BIN_FREQ).sum()

    out = out.reindex(grid)
    for col in FEATURES_PER_DEVICE:
        if col not in out.columns:
            out[col] = 0.0
        out[col] = out[col].ffill().bfill() if col in RATE_FEATURES else out[col].fillna(0.0)
    out["snmp_resp_ratio"] = out["snmp_resp_ratio"].fillna(1.0)
    return out[list(FEATURES_PER_DEVICE)].fillna(0.0)


def build_recent_raw_matrix(
    db: Session,
    window_minutes: int,
    device_ids: list[int] | tuple[int, ...] = DEFAULT_DEVICE_IDS,
) -> tuple[np.ndarray | None, pd.DatetimeIndex | None]:
    """Query indexed recent telemetry and assemble the raw [T, 224] matrix aligned to 1-min bins."""
    last_ts: datetime | None = db.scalar(select(func.max(SnmpTelemetry.timestamp)))
    if last_ts is None:
        return None, None

    cutoff = last_ts - timedelta(minutes=window_minutes + 5)

    snmp_rows = db.execute(
        select(
            SnmpTelemetry.device_id,
            SnmpTelemetry.timestamp,
            SnmpTelemetry.in_pkts_delta,
            SnmpTelemetry.getnexts_delta,
            SnmpTelemetry.setreq_delta,
            SnmpTelemetry.badcomm_delta,
            SnmpTelemetry.resp_delta,
        ).where(SnmpTelemetry.timestamp >= cutoff)
    ).all()
    if not snmp_rows:
        return None, None

    ping_rows = db.execute(
        select(
            PingTelemetry.device_id,
            PingTelemetry.timestamp,
            PingTelemetry.packet_loss,
            PingTelemetry.open_ports_count,
        ).where(PingTelemetry.timestamp >= cutoff)
    ).all()

    syslog_rows = db.execute(
        select(
            SyslogTelemetry.device_id,
            SyslogTelemetry.timestamp,
            SyslogTelemetry.severity,
        ).where(SyslogTelemetry.timestamp >= cutoff)
    ).all()

    snmp_df = pd.DataFrame(
        snmp_rows,
        columns=[
            "device_id",
            "timestamp",
            "in_pkts_delta",
            "getnexts_delta",
            "setreq_delta",
            "badcomm_delta",
            "resp_delta",
        ],
    )
    ping_df = pd.DataFrame(
        ping_rows,
        columns=["device_id", "timestamp", "packet_loss", "open_ports_count"],
    )
    syslog_df = pd.DataFrame(
        syslog_rows,
        columns=["device_id", "timestamp", "severity"],
    )

    end = pd.Timestamp(last_ts).floor("min")
    start = end - pd.Timedelta(minutes=window_minutes + 2)
    grid = pd.date_range(start, end, freq=BIN_FREQ)

    frames = [_device_frame(snmp_df, ping_df, syslog_df, did, grid) for did in device_ids]
    x_raw = pd.concat(frames, axis=1).values.astype(np.float32)
    return x_raw, grid


def cleanup_retention(db: Session, retention_days: int, reference_time: datetime | None = None) -> dict[str, int]:
    """Delete telemetry and score records older than ``retention_days``."""
    now = reference_time or utc_now()
    cutoff = now - timedelta(days=max(1, int(retention_days)))
    counts: dict[str, int] = {}
    for name, model, col in (
        ("snmp_telemetry", SnmpTelemetry, SnmpTelemetry.timestamp),
        ("ping_telemetry", PingTelemetry, PingTelemetry.timestamp),
        ("syslog_telemetry", SyslogTelemetry, SyslogTelemetry.timestamp),
        ("anomaly_scores", AnomalyScoreRecord, AnomalyScoreRecord.data_timestamp),
    ):
        res = db.execute(delete(model).where(col < cutoff))
        counts[name] = int(res.rowcount or 0)
    db.commit()
    return counts
