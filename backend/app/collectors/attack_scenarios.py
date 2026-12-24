"""OT/ICS synthetic attack scenarios shared by evaluation sweep and live remote simulator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

import numpy as np

from app.collectors.realistic_feeder import BASE_PKTS, DeviceTickSample


@dataclass(frozen=True)
class AttackScenario:
    attack_type: str
    protocol: str
    source_ip: str
    destination_ip: str
    expected_behavior: str
    observed_behavior: str
    anomaly_reason: str
    modified_features: tuple[str, ...]
    risk_level: str


ATTACK_SCENARIOS: tuple[AttackScenario, ...] = (
    AttackScenario(
        attack_type="Syslog Failed Login Burst",
        protocol="SYSLOG",
        source_ip="10.10.50.23",
        destination_ip="192.168.41.30",
        expected_behavior="Rare, authorized HMI/engineering login events.",
        observed_behavior="Burst of failed logins and authorization warnings in syslog.",
        anomaly_reason="Repeated authentication failures indicate brute-force or unauthorized access.",
        modified_features=("syslog_warn", "snmp_badcomm"),
        risk_level="HIGH",
    ),
    AttackScenario(
        attack_type="SNMP Traffic Spike",
        protocol="SNMP",
        source_ip="10.10.50.40",
        destination_ip="192.168.43.20",
        expected_behavior="Low-variance periodic SNMP polling counters.",
        observed_behavior="SNMP packet volume and GetNext queries spiked far above baseline.",
        anomaly_reason="Intensive SNMP walk suggests reconnaissance or resource exhaustion.",
        modified_features=("snmp_inpkts", "snmp_getnexts", "snmp_resp_ratio"),
        risk_level="HIGH",
    ),
    AttackScenario(
        attack_type="SNMP Interface Status Change",
        protocol="SNMP",
        source_ip="10.10.51.44",
        destination_ip="192.168.42.20",
        expected_behavior="Stable OT switch link availability and near-zero packet loss.",
        observed_behavior="Elevated packet loss accompanied by interface state syslog warnings.",
        anomaly_reason="Unexpected link flap threatens OT availability.",
        modified_features=("snmp_inpkts", "ping_loss", "syslog_warn"),
        risk_level="MEDIUM",
    ),
    AttackScenario(
        attack_type="SNMP Unauthorized Query",
        protocol="SNMP",
        source_ip="10.10.52.17",
        destination_ip="192.168.41.20",
        expected_behavior="SNMP requests only from authorized management hosts with valid community.",
        observed_behavior="Sharp surge in bad community string counters and SNMP traffic.",
        anomaly_reason="Unauthorized SNMP probing for asset discovery or config enumeration.",
        modified_features=("snmp_badcomm", "snmp_inpkts"),
        risk_level="HIGH",
    ),
    AttackScenario(
        attack_type="Unauthorized PLC Access Attempt",
        protocol="SNMP/SCADA",
        source_ip="10.10.60.12",
        destination_ip="192.168.42.10",
        expected_behavior="PLC management access restricted to known engineering workstations.",
        observed_behavior="Bad community attempts, packet loss spike, and security syslog warnings.",
        anomaly_reason="Unauthorized access attempt against a critical PLC controller.",
        modified_features=("snmp_badcomm", "ping_loss", "syslog_warn"),
        risk_level="CRITICAL",
    ),
    AttackScenario(
        attack_type="Modbus Write Command Anomaly",
        protocol="MODBUS",
        source_ip="10.10.70.8",
        destination_ip="192.168.31.10",
        expected_behavior="PLC write/set operations occur rarely during controlled process updates.",
        observed_behavior="Abnormal burst of SetRequest/write commands with warning syslog events.",
        anomaly_reason="Unauthorized control register write can alter physical water process state.",
        modified_features=("snmp_setreq", "syslog_warn"),
        risk_level="CRITICAL",
    ),
    AttackScenario(
        attack_type="Repeated Polling Behavior",
        protocol="SNMP/ICMP",
        source_ip="10.10.80.15",
        destination_ip="192.168.34.20",
        expected_behavior="Bounded polling cadence and fixed exposed OT service ports.",
        observed_behavior="Elevated GetNext polling with newly exposed service ports.",
        anomaly_reason="Aggressive polling and service enumeration across zone conduit.",
        modified_features=("snmp_getnexts", "ping_ports", "snmp_inpkts"),
        risk_level="MEDIUM",
    ),
    AttackScenario(
        attack_type="Syslog Configuration Change",
        protocol="SNMP/SYSLOG",
        source_ip="10.10.90.9",
        destination_ip="192.168.33.1",
        expected_behavior="Firewall/switch configurations remain unchanged outside maintenance windows.",
        observed_behavior="SNMP SetRequest surge paired with configuration-change syslog warnings.",
        anomaly_reason="Unscheduled configuration change can weaken OT network segmentation.",
        modified_features=("snmp_setreq", "syslog_warn"),
        risk_level="HIGH",
    ),
    AttackScenario(
        attack_type="Syslog Service Restart",
        protocol="SYSLOG",
        source_ip="10.10.91.11",
        destination_ip="192.168.33.20",
        expected_behavior="Continuous uptime on HMI/gateway/switch services.",
        observed_behavior="Service restart warning accompanied by transient packet loss.",
        anomaly_reason="Unexpected service restart can indicate tampering or DoS.",
        modified_features=("syslog_warn", "ping_loss"),
        risk_level="HIGH",
    ),
    AttackScenario(
        attack_type="Network Scan Activity",
        protocol="ICMP/TCP/SNMP",
        source_ip="10.10.92.25",
        destination_ip="192.168.34.1",
        expected_behavior="No port scanning or multi-service discovery inside OT zones.",
        observed_behavior="Multiple open service ports probed alongside elevated SNMP GetNext volume.",
        anomaly_reason="Active network reconnaissance preceding lateral movement.",
        modified_features=("ping_ports", "snmp_getnexts", "snmp_inpkts"),
        risk_level="MEDIUM",
    ),
)

SCENARIO_BY_TYPE: dict[str, AttackScenario] = {s.attack_type: s for s in ATTACK_SCENARIOS}


def _lerp(normal: float, attack: float, severity: float) -> float:
    return normal + severity * (attack - normal)


def apply_attack_to_sample(
    sample: DeviceTickSample,
    scenario: AttackScenario,
    severity: float = 1.0,
    shape_factor: float = 1.0,
) -> DeviceTickSample:
    """Apply an attack scenario scaled by ``severity`` in (0, 1] onto a normal sample."""
    sev = float(np.clip(severity, 0.01, 2.0))
    fac = float(shape_factor)
    base = float(BASE_PKTS[(sample.device_id - 1) % 4])
    at = scenario.attack_type

    inpkts = float(sample.snmp_inpkts)
    getnexts = float(sample.snmp_getnexts)
    resp = float(sample.snmp_resp)
    setreq = float(sample.snmp_setreq)
    badcomm = float(sample.snmp_badcomm)
    loss = float(sample.ping_loss)
    latency = float(sample.latency_ms)
    ports = list(sample.open_ports)
    syslog_w = float(sample.syslog_warn_count)

    if at == "Syslog Failed Login Burst":
        inpkts = _lerp(base, 260 * fac, sev)
        getnexts = _lerp(base * 0.918, 180 * fac, sev)
        resp = _lerp(base, 200 * fac, sev)
        badcomm = _lerp(0, 45 * fac, sev)
        loss = _lerp(0, 5 * fac, sev)
        latency = _lerp(3.5, 35.0 * fac, sev)
        syslog_w = _lerp(0, 14 * fac, sev)
    elif at == "SNMP Traffic Spike":
        inpkts = _lerp(base, 2400 * fac, sev)
        getnexts = _lerp(base * 0.918, 2100 * fac, sev)
        resp = _lerp(base, 180 * fac, sev)
        loss = _lerp(0, 20 * fac, sev)
        latency = _lerp(3.5, 180.0 * fac, sev)
    elif at == "SNMP Interface Status Change":
        inpkts = _lerp(base, 500 * fac, sev)
        getnexts = _lerp(base * 0.918, 280 * fac, sev)
        resp = _lerp(base, 260 * fac, sev)
        loss = _lerp(0, 45 * fac, sev)
        latency = _lerp(3.5, 240.0 * fac, sev)
        syslog_w = _lerp(0, 4 * fac, sev)
    elif at == "SNMP Unauthorized Query":
        inpkts = _lerp(base, 760 * fac, sev)
        getnexts = _lerp(base * 0.918, 500 * fac, sev)
        resp = _lerp(base, 120 * fac, sev)
        badcomm = _lerp(0, 95 * fac, sev)
        loss = _lerp(0, 5 * fac, sev)
        latency = _lerp(3.5, 45.0 * fac, sev)
    elif at == "Unauthorized PLC Access Attempt":
        inpkts = _lerp(base, 900 * fac, sev)
        getnexts = _lerp(base * 0.918, 620 * fac, sev)
        resp = _lerp(base, 120 * fac, sev)
        setreq = _lerp(0, 4 * fac, sev)
        badcomm = _lerp(0, 80 * fac, sev)
        loss = _lerp(0, 35 * fac, sev)
        latency = _lerp(3.5, 220.0 * fac, sev)
        syslog_w = _lerp(0, 5 * fac, sev)
    elif at == "Modbus Write Command Anomaly":
        inpkts = _lerp(base, 700 * fac, sev)
        getnexts = _lerp(base * 0.918, 350 * fac, sev)
        resp = _lerp(base, 90 * fac, sev)
        setreq = _lerp(0, 45 * fac, sev)
        badcomm = _lerp(0, 6 * fac, sev)
        loss = _lerp(0, 15 * fac, sev)
        latency = _lerp(3.5, 95.0 * fac, sev)
        syslog_w = _lerp(0, 6 * fac, sev)
    elif at == "Repeated Polling Behavior":
        inpkts = _lerp(base, 1800 * fac, sev)
        getnexts = _lerp(base * 0.918, 1700 * fac, sev)
        resp = _lerp(base, 1600 * fac, sev)
        latency = _lerp(3.5, 20.0 * fac, sev)
        if sev >= 0.35:
            ports = [
                {"port": 80, "service": "HTTP"},
                {"port": 102, "service": "S7"},
                {"port": 502, "service": "MODBUS"},
                {"port": 161, "service": "SNMP"},
            ]
    elif at == "Syslog Configuration Change":
        inpkts = _lerp(base, 650 * fac, sev)
        getnexts = _lerp(base * 0.918, 260 * fac, sev)
        resp = _lerp(base, 320 * fac, sev)
        setreq = _lerp(0, 30 * fac, sev)
        loss = _lerp(0, 10 * fac, sev)
        latency = _lerp(3.5, 75.0 * fac, sev)
        syslog_w = _lerp(0, 5 * fac, sev)
    elif at == "Syslog Service Restart":
        inpkts = _lerp(base, 420 * fac, sev)
        getnexts = _lerp(base * 0.918, 230 * fac, sev)
        resp = _lerp(base, 210 * fac, sev)
        loss = _lerp(0, 30 * fac, sev)
        latency = _lerp(3.5, 160.0 * fac, sev)
        syslog_w = _lerp(0, 6 * fac, sev)
    else:  # Network Scan Activity
        inpkts = _lerp(base, 1500 * fac, sev)
        getnexts = _lerp(base * 0.918, 1320 * fac, sev)
        resp = _lerp(base, 1200 * fac, sev)
        latency = _lerp(3.5, 18.0 * fac, sev)
        if sev >= 0.35:
            ports = [
                {"port": 21, "service": "FTP"},
                {"port": 22, "service": "SSH"},
                {"port": 80, "service": "HTTP"},
                {"port": 102, "service": "S7"},
                {"port": 502, "service": "MODBUS"},
                {"port": 161, "service": "SNMP"},
            ]

    return DeviceTickSample(
        device_id=sample.device_id,
        timestamp=sample.timestamp,
        snmp_inpkts=max(1, int(round(inpkts))),
        snmp_getnexts=max(0, int(round(getnexts))),
        snmp_resp=max(0, int(round(resp))),
        snmp_setreq=max(0, int(round(setreq))),
        snmp_badcomm=max(0, int(round(badcomm))),
        ping_loss=min(100, max(0, int(round(loss)))),
        latency_ms=round(max(0.4, latency), 1),
        open_ports=ports,
        syslog_warn_count=max(0, int(round(syslog_w))),
        device_role=sample.device_role,
    )


def inject_attacks_on_matrix(
    x_raw: np.ndarray,
    grid: list[datetime],
    device_ids: list[int],
    schedule: list[tuple[int, int, AttackScenario]],
    severity: float = 1.0,
    target_count: int = 5,
    rng: np.random.Generator | None = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Return ``(x_attacked, ground_truth)`` by applying scheduled attacks to ``x_raw``.

    When ``rng`` is provided, each attack selects a seeded random contiguous station slice
    so evaluation spans all 7 IEC 62443 zones rather than always targeting ``device_ids[:5]``.
    """
    x_out = np.array(x_raw, dtype=np.float32, copy=True)
    y_true = np.zeros(len(grid), dtype=bool)
    id_to_slot = {did: idx for idx, did in enumerate(device_ids)}
    n_devs = len(device_ids)
    eff_count = max(1, min(int(target_count), n_devs))

    for start_idx, duration, scenario in schedule:
        if rng is not None and n_devs > eff_count:
            # Pick a random starting station offset (4 devices/station) so every zone gets evaluated
            max_offset = n_devs - eff_count
            offset_idx = int(rng.integers(0, max_offset + 1))
            targets = set(device_ids[offset_idx : offset_idx + eff_count])
        else:
            targets = set(device_ids[:eff_count])

        for offset in range(duration):
            t = start_idx + offset
            if not (0 <= t < len(grid)):
                continue
            y_true[t] = True
            for did in targets:
                slot = id_to_slot[did]
                base_vec = x_out[t, slot * 8 : (slot + 1) * 8]
                n_ports = max(1, int(round(float(base_vec[6]))))
                sample = DeviceTickSample(
                    device_id=did,
                    timestamp=grid[t],
                    snmp_inpkts=max(1, int(round(float(base_vec[0])))),
                    snmp_getnexts=max(0, int(round(float(base_vec[1])))),
                    snmp_resp=max(0, int(round(float(base_vec[0] * base_vec[2])))),
                    snmp_setreq=max(0, int(round(float(base_vec[3])))),
                    snmp_badcomm=max(0, int(round(float(base_vec[4])))),
                    ping_loss=max(0, int(round(float(base_vec[5])))),
                    latency_ms=3.5,
                    open_ports=[{"port": 443, "service": "HTTPS"}] * n_ports,
                    syslog_warn_count=max(0, int(round(float(base_vec[7])))),
                    device_role="plc",
                )
                attacked = apply_attack_to_sample(sample, scenario, severity=severity)
                x_out[t, slot * 8 : (slot + 1) * 8] = attacked.feature_vector()

    return x_out, y_true


def scenario_to_dict(scenario: AttackScenario) -> dict[str, Any]:
    return {
        "attack_type": scenario.attack_type,
        "protocol": scenario.protocol,
        "source_ip": scenario.source_ip,
        "destination_ip": scenario.destination_ip,
        "expected_behavior": scenario.expected_behavior,
        "observed_behavior": scenario.observed_behavior,
        "anomaly_reason": scenario.anomaly_reason,
        "modified_features": list(scenario.modified_features),
        "risk_level": scenario.risk_level,
    }
