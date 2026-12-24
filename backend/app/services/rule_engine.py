"""Hybrid OT/ICS deterministic signature rules and IEC 62443 zone-to-zone conduit policy engine.

Designed around an Open/Closed ``RuleEngine`` registry:
  - Built-in OT signatures (``OT-SIG-001..004``) and IEC 62443 cross-segment conduit policy
    (``OT-CONDUIT-001``) run deterministically alongside the ML Ensemble.
  - New OT signatures can be registered via ``RuleEngine.register_rule(...)`` without modifying
    evaluation logic.
  - Incidents transparently report ``detection_source``: ``HYBRID``, ``RULE``, ``CONDUIT``, or ``ML``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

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


@dataclass(frozen=True)
class DeviceTelemetryContext:
    """Per-device snapshot of raw 1-minute OT telemetry passed to signature rules."""

    device_id: int
    device_name: str
    device_type: str
    zone: str
    features: dict[str, float]


class DeviceSignatureRule(Protocol):
    """Protocol for pluggable per-device OT signature rules."""

    rule_id: str

    def evaluate(self, ctx: DeviceTelemetryContext) -> RuleMatch | None: ...


@dataclass(frozen=True)
class DeclarativeSignatureRule:
    """Composable rule evaluating a predicate and evidence formatter on device telemetry."""

    rule_id: str
    title: str
    protocol: str
    severity: str
    predicate: Callable[[DeviceTelemetryContext], bool]
    evidence_fn: Callable[[DeviceTelemetryContext], str]
    attack_type_fn: Callable[[DeviceTelemetryContext], str]
    category: str = "signature"

    def evaluate(self, ctx: DeviceTelemetryContext) -> RuleMatch | None:
        if not self.predicate(ctx):
            return None
        return RuleMatch(
            rule_id=self.rule_id,
            category=self.category,
            title=self.title,
            attack_type=self.attack_type_fn(ctx),
            protocol=self.protocol,
            severity=self.severity,
            device_id=ctx.device_id,
            device_name=ctx.device_name,
            zone=ctx.zone,
            evidence=self.evidence_fn(ctx),
        )


_SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _builtin_signature_rules() -> list[DeviceSignatureRule]:
    return [
        DeclarativeSignatureRule(
            rule_id="OT-SIG-002",
            title="Unauthorized Control / Modbus Write Burst",
            protocol="MODBUS",
            severity="CRITICAL",
            predicate=lambda c: (
                c.features.get("snmp_setreq", 0.0) >= 12.0
                and c.features.get("syslog_warn", 0.0) >= 3.0
            ),
            attack_type_fn=lambda _c: "Modbus Write Command Anomaly",
            evidence_fn=lambda c: (
                f"snmp_setreq={c.features.get('snmp_setreq', 0.0):.0f}/min and "
                f"syslog_warn={c.features.get('syslog_warn', 0.0):.0f}/min on {c.device_name}"
            ),
        ),
        DeclarativeSignatureRule(
            rule_id="OT-SIG-001",
            title="SNMP Invalid Community Burst",
            protocol="SNMP/SCADA",
            severity="HIGH",
            predicate=lambda c: c.features.get("snmp_badcomm", 0.0) >= 20.0,
            attack_type_fn=lambda c: (
                "Unauthorized PLC Access Attempt"
                if c.device_type == "plc"
                else "SNMP Unauthorized Query"
            ),
            evidence_fn=lambda c: (
                f"snmp_badcomm={c.features.get('snmp_badcomm', 0.0):.0f} failures/min on {c.device_name}"
            ),
        ),
        DeclarativeSignatureRule(
            rule_id="OT-SIG-003",
            title="Unexpected Exposed OT Ports / Scan",
            protocol="ICMP/TCP/SNMP",
            severity="MEDIUM",
            predicate=lambda c: c.features.get("ping_ports", 0.0) >= 4.0,
            attack_type_fn=lambda _c: "Network Scan Activity",
            evidence_fn=lambda c: (
                f"ping_ports={c.features.get('ping_ports', 0.0):.0f} exposed ports detected on {c.device_name}"
            ),
        ),
        DeclarativeSignatureRule(
            rule_id="OT-SIG-004",
            title="Severe OT Availability / Link Loss",
            protocol="ICMP/SNMP",
            severity="HIGH",
            predicate=lambda c: c.features.get("ping_loss", 0.0) >= 60.0,
            attack_type_fn=lambda _c: "SNMP Interface Status Change",
            evidence_fn=lambda c: (
                f"ping_loss={c.features.get('ping_loss', 0.0):.0f}% packet loss on {c.device_name}"
            ),
        ),
    ]


class RuleEngine:
    """Extensible OT signature & IEC 62443 conduit policy evaluator."""

    def __init__(
        self,
        signature_rules: list[DeviceSignatureRule] | None = None,
        conduit_policies: tuple[ConduitPolicyRule, ...] = CONDUIT_POLICIES,
    ) -> None:
        self._signature_rules: list[DeviceSignatureRule] = (
            list(signature_rules) if signature_rules is not None else _builtin_signature_rules()
        )
        self._conduit_policies: tuple[ConduitPolicyRule, ...] = conduit_policies

    def register_rule(self, rule: DeviceSignatureRule) -> None:
        """Append or replace a per-device signature rule by ``rule_id``."""
        self._signature_rules = [r for r in self._signature_rules if r.rule_id != rule.rule_id]
        self._signature_rules.append(rule)

    def registered_rule_ids(self) -> list[str]:
        return [r.rule_id for r in self._signature_rules]

    def list_conduit_policies(self) -> list[dict[str, str]]:
        return [
            {
                "policy_id": p.policy_id,
                "source_zone": p.source_zone,
                "target_zone": p.target_zone,
                "action": p.action,
                "protocols": p.protocols,
                "rationale": p.rationale,
            }
            for p in self._conduit_policies
        ]

    def evaluate(
        self,
        raw_row: np.ndarray,
        channel_names: list[str],
        devices_by_id: dict[int, Device],
    ) -> list[RuleMatch]:
        """Evaluate all registered per-device signatures and cross-segment conduit checks."""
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
            ctx = DeviceTelemetryContext(
                device_id=did,
                device_name=dev.name if dev else f"Device {did}",
                device_type=dev.device_type if dev else "unknown",
                zone=dev.zone if dev else "Unknown",
                features=feats,
            )

            triggered_this_dev = False
            for rule in self._signature_rules:
                hit = rule.evaluate(ctx)
                if hit is not None:
                    triggered_this_dev = True
                    matches.append(hit)

            if triggered_this_dev:
                if "Wastewater" in ctx.zone:
                    active_ww_zones.add(ctx.zone)
                elif "Potable" in ctx.zone:
                    active_dw_zones.add(ctx.zone)

        # OT-CONDUIT-001: Cross-segment simultaneous intrusion spanning Wastewater & Potable Water
        if active_ww_zones and active_dw_zones and matches:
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


DEFAULT_RULE_ENGINE = RuleEngine()


def list_conduit_policies() -> list[dict[str, str]]:
    return DEFAULT_RULE_ENGINE.list_conduit_policies()


def evaluate_hybrid_rules(
    raw_row: np.ndarray,
    channel_names: list[str],
    devices_by_id: dict[int, Device],
) -> list[RuleMatch]:
    """Evaluate deterministic OT signature rules and IEC 62443 conduit isolation checks."""
    return DEFAULT_RULE_ENGINE.evaluate(raw_row, channel_names, devices_by_id)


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
