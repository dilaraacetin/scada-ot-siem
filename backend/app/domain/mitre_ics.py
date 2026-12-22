"""Single source of truth for MITRE ATT&CK for ICS mapping and honest attack attribution."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreIcsMapping:
    technique_id: str
    technique_name: str
    tactic: str
    description: str
    recommended_actions: tuple[str, ...] = ()


UNMAPPED_MITRE = MitreIcsMapping(
    technique_id="N/A",
    technique_name="Unmapped",
    tactic="N/A",
    description="Anomaly did not match a specific MITRE ATT&CK for ICS rule; requires analyst triage.",
    recommended_actions=(
        "Verify whether scheduled OT maintenance or engineering work is active on the target asset.",
        "Inspect top deviating telemetry channels against recent SNMP/Syslog baselines.",
        "Correlate with adjacent assets in the same IEC 62443 zone before taking containment action.",
    ),
)

MITRE_BY_ATTACK_TYPE: dict[str, MitreIcsMapping] = {
    "SNMP Traffic Spike": MitreIcsMapping(
        "T0846", "Remote System Discovery", "Discovery",
        "High SNMP query burst indicates asset enumeration or polling flood.",
        (
            "Identify the source IP polling the target asset via firewall/conduit logs.",
            "Confirm whether an authorized NMS/SCADA poller changed its polling interval.",
            "Block unauthorized SNMP UDP/161 sources at the zone OT Firewall without disrupting PLC control traffic.",
        ),
    ),
    "SNMP Unauthorized Query": MitreIcsMapping(
        "T0846", "Remote System Discovery", "Discovery",
        "Unauthorized SNMP community queries targeting OT asset inventory.",
        (
            "Check Syslog and OT Firewall logs for the source IP sending invalid SNMP community strings.",
            "Verify SNMP ACLs restrict access strictly to the SCADA polling host.",
            "Rotate default or exposed SNMP community strings during the next approved maintenance window.",
        ),
    ),
    "Repeated Polling Behavior": MitreIcsMapping(
        "T0846", "Remote System Discovery", "Discovery",
        "Abnormal GetNext polling and exposed service enumeration.",
        (
            "Review SNMP GetNext/walk source hosts against the authorized SCADA management allowlist.",
            "Verify no rogue engineering laptop is connected to the station SCALANCE switch.",
            "Rate-limit or restrict SNMP access on the affected IEC 62443 conduit.",
        ),
    ),
    "Network Scan Activity": MitreIcsMapping(
        "T0846", "Remote System Discovery", "Discovery",
        "Multi-port scanning across OT zone/conduit boundaries.",
        (
            "Inspect OT Firewall flow logs to identify the scanning host crossing conduit boundaries.",
            "Verify unexpected open ports on the target PLC/HMI and confirm engineering ports (TCP 102/502) are restricted.",
            "Quarantine the scanning source host and check for follow-on credential or Modbus write attempts.",
        ),
    ),
    "SNMP Interface Status Change": MitreIcsMapping(
        "T0826", "Loss of Availability", "Impact",
        "Unexpected link flap or packet loss threatening OT availability.",
        (
            "Contact plant operations to verify physical cabling, switch port health, and power stability.",
            "Inspect SCALANCE switch Syslog for link-down, STP topology changes, or broadcast storms.",
            "Confirm fail-safe PLC behavior and prepare redundant telemetry path if packet loss persists.",
        ),
    ),
    "Unauthorized PLC Access Attempt": MitreIcsMapping(
        "T0812", "Default Credentials", "Lateral Movement",
        "Weak/invalid community access attempt against a PLC controller.",
        (
            "Isolate the offending source IP at the OT Firewall and audit active sessions to the PLC.",
            "Verify whether the source is a compromised HMI, engineering workstation, or rogue device.",
            "Audit PLC protection level and ensure default passwords/community strings are disabled.",
        ),
    ),
    "Modbus Write Command Anomaly": MitreIcsMapping(
        "T0855", "Unauthorized Command Message", "Impair Process Control",
        "Abnormal control/write command burst capable of altering physical process state.",
        (
            "Alert the plant operator immediately to verify physical pump/valve setpoints on the HMI.",
            "Identify the Modbus/control write source IP and compare against the authorized SCADA master.",
            "Do NOT hard-reboot the PLC remotely; block unauthorized write sources at the conduit firewall and validate PLC program integrity.",
        ),
    ),
    "Syslog Failed Login Burst": MitreIcsMapping(
        "T0859", "Valid Accounts", "Initial Access",
        "Repeated authentication failures indicating brute-force or credential abuse.",
        (
            "Review Syslog authentication entries to determine targeted account and source IP.",
            "Confirm whether an operator or technician is experiencing credential lockouts.",
            "Block external/lateral brute-force sources at the OT Firewall and enforce account lockout/MFA on jump hosts.",
        ),
    ),
    "Syslog Service Restart": MitreIcsMapping(
        "T0816", "Device Restart/Shutdown", "Inhibit Response Function",
        "Unexpected restart of a critical OT/HMI service.",
        (
            "Confirm with plant operators whether a manual HMI/PLC restart or firmware update was performed.",
            "Inspect Syslog events immediately preceding the restart for crash dumps or remote shutdown commands.",
            "Verify the controller returned to RUN mode with expected process parameters and intact alarm reporting.",
        ),
    ),
    "Syslog Configuration Change": MitreIcsMapping(
        "T0836", "Modify Parameter", "Impair Process Control",
        "Unscheduled network or controller parameter modification.",
        (
            "Compare running PLC/firewall configuration against the last golden backup.",
            "Check change-management tickets to verify if an approved engineering update occurred.",
            "If unauthorized, escalate to OT incident response and prepare controlled rollback with plant engineering.",
        ),
    ),
}


def lookup_mitre(attack_type: str | None) -> MitreIcsMapping:
    if not attack_type:
        return UNMAPPED_MITRE
    return MITRE_BY_ATTACK_TYPE.get(attack_type, UNMAPPED_MITRE)


def infer_attack_attribution(top_feature_names: list[str]) -> tuple[str, str]:
    """Infer ``(attack_type, protocol)`` strictly from top deviating features.

    Returns ``("Unclassified OT Anomaly", "OT")`` when no specific signature matches
    (never misattributes unknown anomalies to Network Scan).
    """
    joined = " ".join(top_feature_names).lower()
    if "snmp_badcomm" in joined and ("ping_loss" in joined or "syslog_warn" in joined):
        return "Unauthorized PLC Access Attempt", "SNMP/SCADA"
    if "snmp_badcomm" in joined:
        return "SNMP Unauthorized Query", "SNMP"
    if "snmp_setreq" in joined and "syslog_warn" in joined:
        return "Modbus Write Command Anomaly", "MODBUS"
    if "snmp_setreq" in joined:
        return "Syslog Configuration Change", "SNMP/SYSLOG"
    if "ping_ports" in joined:
        return "Network Scan Activity", "ICMP/TCP/SNMP"
    if "syslog_warn" in joined and "ping_loss" in joined:
        return "Syslog Service Restart", "SYSLOG"
    if "syslog_warn" in joined:
        return "Syslog Failed Login Burst", "SYSLOG"
    if "ping_loss" in joined:
        return "SNMP Interface Status Change", "SNMP"
    if "snmp_inpkts" in joined or "snmp_getnexts" in joined:
        return "SNMP Traffic Spike", "SNMP"
    return "Unclassified OT Anomaly", "OT"
