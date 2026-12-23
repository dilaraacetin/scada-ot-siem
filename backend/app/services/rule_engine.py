"""Hybrid OT/ICS deterministic signature rules and IEC 62443 zone-to-zone conduit policy engine.

Runs alongside the semi-supervised ML Ensemble so:
  - Known high-confidence OT signatures and zone conduit violations fire deterministically.
  - Novel / subtle / multi-channel drifts are captured by the ML Ensemble.
  - Incidents transparently report ``detection_source``: ``HYBRID``, ``RULE``, ``CONDUIT``, or ``ML``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np

from app.ml.xai import parse_channel_name
from app.repositories.models import Device


@dataclass(frozen=True)
class ConduitPolicyRule:
    policy_id: str
    source_zone: str
    target_zone: str
    action: str  # ALLOW | DENY
    protocols: str
    rationale: str


# Explicit IEC 62443 Zone-to-Zone Conduit Matrix for the Water Management SCADA architecture
CONDUIT_POLICIES: tuple[ConduitPolicyRule, ...] = (
    ConduitPolicyRule(
        "POL-WW-01",
        "Zone-L1-Wastewater-Pump1",
        "Zone-L2-Wastewater-Plant",
        "ALLOW",
        "Modbus/TCP, SNMPv2c, ICMP",
        "Field wastewater pump telemetry reports upstream to WW-Plant SCADA.",
    ),
    ConduitPolicyRule(
        "POL-WW-02",
        "Zone-L1-Wastewater-Pump2",
        "Zone-L2-Wastewater-Plant",
        "ALLOW",
        "Modbus/TCP, SNMPv2c, ICMP",
        "Field wastewater pump telemetry reports upstream to WW-Plant SCADA.",
    ),
    ConduitPolicyRule(
        "POL-DW-01",
        "Zone-L1-Potable-Pump1",
        "Zone-L2-Potable-Plant",
        "ALLOW",
        "Modbus/TCP, SNMPv2c, ICMP",
        "Potable pump telemetry reports upstream to DW-Plant SCADA.",
    ),
    ConduitPolicyRule(
        "POL-DW-02",
        "Zone-L1-Potable-Pump2",
        "Zone-L2-Potable-Plant",
        "ALLOW",
        "Modbus/TCP, SNMPv2c, ICMP",
        "Potable pump telemetry reports upstream to DW-Plant SCADA.",
    ),
    ConduitPolicyRule(
        "POL-DW-03",
        "Zone-L1-Potable-Reservoir",
        "Zone-L2-Potable-Plant",
        "ALLOW",
        "Modbus/TCP, SNMPv2c",
        "Reservoir level/valve telemetry reports upstream to DW-Plant.",
    ),
    ConduitPolicyRule(
        "POL-DMZ-01",
        "Zone-L2-Wastewater-Plant",
        "SCADA-Core-DMZ",
        "ALLOW",
        "SNMPv2c, Syslog UDP/5514",
        "Aggregated plant telemetry forwarded through DMZ firewall to OT-SIEM.",
    ),
    ConduitPolicyRule(
        "POL-DMZ-02",
        "Zone-L2-Potable-Plant",
        "SCADA-Core-DMZ",
        "ALLOW",
        "SNMPv2c, Syslog UDP/5514",
        "Aggregated plant telemetry forwarded through DMZ firewall to OT-SIEM.",
    ),
    ConduitPolicyRule(
        "POL-SEG-DENY-01",
        "Wastewater OT Segment (L1/L2)",
        "Potable Water OT Segment (L1/L2)",
        "DENY",
        "ANY",
        "Strict IEC 62443 segment isolation: wastewater assets must never communicate with potable water zones.",
    ),
    ConduitPolicyRule(
        "POL-SEG-DENY-02",
        "Zone-L1-Field (Direct)",
        "Zone-L1-Field (Peer Station)",
        "DENY",
        "Modbus/TCP, SNMP Set",
        "No direct peer-to-peer L1 pump-to-pump control writes permitted outside L2 supervisory conduit.",
    ),
)


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    category: str  # signature | conduit
    title: str
    attack_type: str
    protocol: str
    severity: str
    device_id: int | None
    device_name: str
    zone: str
    evidence: str


_SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def list_conduit_policies() -> list[dict[str, str]]:
    return [
        {
            "policy_id": p.policy_id,
            "source_zone": p.source_zone,
            "target_zone": p.target_zone,
            "action": p.action,
            "protocols": p.protocols,
            "rationale": p.rationale,
        }
        for p in CONDUIT_POLICIES
    ]


def evaluate_hybrid_rules(
    raw_row: np.ndarray,
    channel_names: list[str],
    devices_by_id: dict[int, Device],
) -> list[RuleMatch]:
    """Evaluate deterministic OT signature rules and IEC 62443 conduit isolation checks on one window."""
    # Aggregate per-device feature values from the latest 1-minute raw telemetry row
    by_dev: dict[int, dict[str, float]] = {}
    for idx, ch in enumerate(channel_names):
        if idx >= len(raw_row):
            break
        did, feat = parse_channel_name(ch)
        if did is None:
            continue
        by_dev.setdefault(did, {})[feat] = float(raw_row[idx])

    matches: list[RuleMatch] = []
    active_ww_zones: set[str] = set()
    active_dw_zones: set[str] = set()

    for did, feats in by_dev.items():
        dev = devices_by_id.get(did)
        dev_name = dev.name if dev else f"Device {did}"
        zone = dev.zone if dev else "Unknown"

        setreq = feats.get("snmp_setreq", 0.0)
        badcomm = feats.get("snmp_badcomm", 0.0)
        ports = feats.get("ping_ports", 0.0)
        loss = feats.get("ping_loss", 0.0)
        syslog_w = feats.get("syslog_warn", 0.0)

        triggered_this_dev = False

        # OT-SIG-002: High-confidence unauthorized control / Modbus write burst
        if setreq >= 12.0 and syslog_w >= 3.0:
            triggered_this_dev = True
            matches.append(
                RuleMatch(
                    rule_id="OT-SIG-002",
                    category="signature",
                    title="Unauthorized Control / Modbus Write Burst",
                    attack_type="Modbus Write Command Anomaly",
                    protocol="MODBUS",
                    severity="CRITICAL",
                    device_id=did,
                    device_name=dev_name,
                    zone=zone,
                    evidence=f"snmp_setreq={setreq:.0f}/min and syslog_warn={syslog_w:.0f}/min on {dev_name}",
                )
            )
        # OT-SIG-001: SNMP community brute-force / invalid credential burst
        elif badcomm >= 20.0:
            triggered_this_dev = True
            matches.append(
                RuleMatch(
                    rule_id="OT-SIG-001",
                    category="signature",
                    title="SNMP Invalid Community Burst",
                    attack_type="Unauthorized PLC Access Attempt" if (dev and dev.device_type == "plc") else "SNMP Unauthorized Query",
                    protocol="SNMP/SCADA",
                    severity="HIGH",
                    device_id=did,
                    device_name=dev_name,
                    zone=zone,
                    evidence=f"snmp_badcomm={badcomm:.0f} failures/min on {dev_name}",
                )
            )
        # OT-SIG-003: Multi-port OT reconnaissance scan
        elif ports >= 4.0:
            triggered_this_dev = True
            matches.append(
                RuleMatch(
                    rule_id="OT-SIG-003",
                    category="signature",
                    title="Unexpected Exposed OT Ports / Scan",
                    attack_type="Network Scan Activity",
                    protocol="ICMP/TCP/SNMP",
                    severity="MEDIUM",
                    device_id=did,
                    device_name=dev_name,
                    zone=zone,
                    evidence=f"ping_ports={ports:.0f} exposed ports detected on {dev_name}",
                )
            )
        # OT-SIG-004: Severe OT link loss / availability degradation
        elif loss >= 60.0:
            triggered_this_dev = True
            matches.append(
                RuleMatch(
                    rule_id="OT-SIG-004",
                    category="signature",
                    title="Severe OT Availability / Link Loss",
                    attack_type="SNMP Interface Status Change",
                    protocol="ICMP/SNMP",
                    severity="HIGH",
                    device_id=did,
                    device_name=dev_name,
                    zone=zone,
                    evidence=f"ping_loss={loss:.0f}% packet loss on {dev_name}",
                )
            )

        if triggered_this_dev:
            if "Wastewater" in zone:
                active_ww_zones.add(zone)
            elif "Potable" in zone:
                active_dw_zones.add(zone)

    # OT-CONDUIT-001: Cross-segment simultaneous intrusion spanning Wastewater & Potable Water zones
    if active_ww_zones and active_dw_zones:
        first = matches[0]
        matches.insert(
            0,
            RuleMatch(
                rule_id="OT-CONDUIT-001",
                category="conduit",
                title="Cross-Segment IEC 62443 Conduit Policy Violation",
                attack_type="Network Scan Activity",
                protocol="IEC62443-CONDUIT",
                severity="CRITICAL",
                device_id=first.device_id,
                device_name=first.device_name,
                zone=first.zone,
                evidence=(
                    f"Policy POL-SEG-DENY-01 violated: simultaneous intrusion signals across "
                    f"Wastewater ({', '.join(sorted(active_ww_zones))}) and "
                    f"Potable Water ({', '.join(sorted(active_dw_zones))}) segments."
                ),
            ),
        )

    matches.sort(key=lambda r: -_SEV_ORDER.get(r.severity, 0))
    return matches


def serialize_rule_matches(matches: list[RuleMatch]) -> list[dict[str, Any]]:
    return [
        {
            "rule_id": m.rule_id,
            "category": m.category,
            "title": m.title,
            "attack_type": m.attack_type,
            "protocol": m.protocol,
            "severity": m.severity,
            "device_id": m.device_id,
            "device_name": m.device_name,
            "zone": m.zone,
            "evidence": m.evidence,
        }
        for m in matches
    ]
