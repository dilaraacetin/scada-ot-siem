/**
 * Single canonical naming dictionary for IEC 62443 zones, OT telemetry features,
 * MITRE ATT&CK for ICS kill-chain stages, and recommended OT response playbooks.
 */

export interface ZoneDictionaryEntry {
  zoneId: string;
  shortName: string;
  fullName: string;
  stationPrefix: string;
  segment: "Wastewater" | "Potable";
}

export const ZONE_GLOSSARY: Record<string, ZoneDictionaryEntry> = {
  "Zone-L1-Wastewater-Pump1": {
    zoneId: "Zone-L1-Wastewater-Pump1",
    shortName: "WW-Pump 1",
    fullName: "Wastewater Pump Station 1",
    stationPrefix: "AS-Terfi 1",
    segment: "Wastewater",
  },
  "Zone-L1-Wastewater-Pump2": {
    zoneId: "Zone-L1-Wastewater-Pump2",
    shortName: "WW-Pump 2",
    fullName: "Wastewater Pump Station 2",
    stationPrefix: "AS-Terfi 2",
    segment: "Wastewater",
  },
  "Zone-L2-Wastewater-Plant": {
    zoneId: "Zone-L2-Wastewater-Plant",
    shortName: "WW-Plant",
    fullName: "Wastewater Treatment Plant",
    stationPrefix: "AS-Aritma",
    segment: "Wastewater",
  },
  "Zone-L2-Potable-Plant": {
    zoneId: "Zone-L2-Potable-Plant",
    shortName: "DW-Plant",
    fullName: "Potable Water Treatment Plant",
    stationPrefix: "IS-Aritma",
    segment: "Potable",
  },
  "Zone-L1-Potable-Pump1": {
    zoneId: "Zone-L1-Potable-Pump1",
    shortName: "DW-Pump 1",
    fullName: "Potable Water Pump Station 1",
    stationPrefix: "IS-Terfi 1",
    segment: "Potable",
  },
  "Zone-L1-Potable-Pump2": {
    zoneId: "Zone-L1-Potable-Pump2",
    shortName: "DW-Pump 2",
    fullName: "Potable Water Pump Station 2",
    stationPrefix: "IS-Terfi 2",
    segment: "Potable",
  },
  "Zone-L1-Potable-Reservoir": {
    zoneId: "Zone-L1-Potable-Reservoir",
    shortName: "DW-Reservoir",
    fullName: "Potable Water Reservoir",
    stationPrefix: "IS-Depo",
    segment: "Potable",
  },
};

export function formatZoneShort(zoneId?: string | null): string {
  if (!zoneId) return "Unknown Zone";
  return ZONE_GLOSSARY[zoneId]?.shortName ?? zoneId.replace(/^Zone-L[12]-/, "");
}

export function formatZoneFull(zoneId?: string | null): string {
  if (!zoneId) return "Unknown Zone";
  const entry = ZONE_GLOSSARY[zoneId];
  return entry ? `${entry.shortName} (${entry.fullName})` : zoneId;
}

export interface FeatureMeta {
  label: string;
  unit: string;
}

export const FEATURE_GLOSSARY: Record<string, FeatureMeta> = {
  snmp_inpkts: { label: "SNMP Inbound Packets", unit: "pkts/min" },
  snmp_getnexts: { label: "SNMP Walk / GetNext", unit: "reqs/min" },
  snmp_setreq: { label: "SNMP / Control Write Requests", unit: "reqs/min" },
  snmp_badcomm: { label: "Invalid Community / Auth Failures", unit: "fails/min" },
  snmp_resp: { label: "SNMP Outbound Responses", unit: "pkts/min" },
  ping_latency: { label: "ICMP Latency", unit: "ms" },
  ping_loss: { label: "ICMP Packet Loss", unit: "%" },
  ping_ports: { label: "Exposed Open Ports", unit: "ports" },
  syslog_warn: { label: "Syslog Warnings & Criticals", unit: "events/min" },
};

export function getFeatureMeta(feature: string): FeatureMeta {
  return FEATURE_GLOSSARY[feature.toLowerCase()] ?? { label: feature, unit: "" };
}

export function formatBaselineMultiple(observed: number, expected: number): {
  multiple: number;
  display: string;
  direction: "above" | "below" | "new";
} {
  const absExp = Math.abs(expected);
  const absObs = Math.abs(observed);
  if (absExp < 0.25) {
    const delta = observed - expected;
    if (Math.abs(delta) < 0.01) {
      return { multiple: 1, display: "1.0×", direction: "above" };
    }
    // Scale baseline-0 jumps proportionally so they stay visually comparable on the bar chart
    const pseudo = Math.min(25, Math.max(2, absObs + 1));
    return {
      multiple: pseudo,
      display: `+${absObs >= 10 ? Math.round(absObs) : absObs.toFixed(1)} vs 0`,
      direction: "new",
    };
  }
  const ratio = observed / expected;
  if (ratio >= 1) {
    return {
      multiple: ratio,
      display: `${ratio >= 10 ? ratio.toFixed(1) : ratio.toFixed(2)}×`,
      direction: "above",
    };
  }
  return {
    multiple: Math.max(0.05, ratio),
    display: `${ratio.toFixed(2)}×`,
    direction: "below",
  };
}

export const TACTIC_KILLCHAIN_ORDER: Record<string, number> = {
  Discovery: 1,
  "Initial Access": 2,
  "Lateral Movement": 3,
  "Impair Process Control": 4,
  "Inhibit Response Function": 5,
  Impact: 6,
};

export const MITRE_PLAYBOOKS: Record<string, string[]> = {
  T0846: [
    "Inspect OT Firewall flow logs to identify the host performing SNMP polling or port scanning across conduits.",
    "Confirm whether an authorized NMS/SCADA poller changed its scan schedule or if an unauthorized host joined the station switch.",
    "Block unauthorized discovery sources at the zone OT Firewall without interrupting live PLC control loops.",
  ],
  T0855: [
    "Alert the plant operator immediately to verify physical pump/valve setpoints on the station HMI.",
    "Identify the Modbus/control write source IP and compare against the authorized SCADA master allowlist.",
    "Do NOT remotely reboot the PLC; block unauthorized write sources at the conduit firewall and verify PLC logic integrity.",
  ],
  T0812: [
    "Isolate the offending source IP at the OT Firewall and audit active sessions targeting the PLC.",
    "Verify whether the source is a compromised HMI, engineering laptop, or rogue device on the SCALANCE switch.",
    "Audit PLC access protection levels and rotate exposed SNMP community strings during the next maintenance window.",
  ],
  T0859: [
    "Review Syslog authentication logs to identify the targeted account and offending source IP.",
    "Confirm with plant technicians whether a legitimate operator is experiencing credential issues.",
    "Block lateral brute-force sources at the OT Firewall and enforce lockout/MFA on engineering jump hosts.",
  ],
  T0826: [
    "Coordinate with plant operations to verify physical Ethernet cabling, switch ports, and station power stability.",
    "Inspect SCALANCE switch Syslog for link flaps, STP topology changes, or broadcast storms.",
    "Confirm fail-safe PLC operation and monitor redundant communication paths until packet loss stabilizes.",
  ],
  T0816: [
    "Verify with plant operators whether a planned HMI/PLC restart or firmware update was scheduled.",
    "Inspect Syslog events immediately preceding the restart for fault dumps or unauthorized shutdown commands.",
    "Confirm the controller returned to RUN mode with expected process parameters and intact alarm reporting.",
  ],
  T0836: [
    "Compare running PLC/firewall configuration against the last verified golden backup.",
    "Check change-management records for any approved engineering parameter modification.",
    "If unauthorized, escalate to OT incident response and coordinate a controlled rollback with plant engineering.",
  ],
};

export type ActionPriority = "NOW" | "NEXT" | "MONITOR";

export function computeActionPriority(
  severity: string,
  assetCriticality = "medium",
  criticalCveCount = 0
): ActionPriority {
  const sev = severity.toUpperCase();
  const crit = assetCriticality.toLowerCase();
  if (sev === "CRITICAL") return "NOW";
  if (criticalCveCount > 0 && (sev === "HIGH" || sev === "MEDIUM")) return "NOW";
  if (sev === "HIGH" && crit === "critical") return "NOW";
  if (sev === "HIGH" || (sev === "MEDIUM" && (crit === "critical" || crit === "high"))) {
    return "NEXT";
  }
  return "MONITOR";
}

export function actionPriorityBadgeClass(priority: ActionPriority): string {
  switch (priority) {
    case "NOW":
      return "border-[#EF4444]/45 bg-[#EF4444]/15 text-[#FCA5A5]";
    case "NEXT":
      return "border-[#EAB308]/40 bg-[#EAB308]/12 text-[#FDE047]";
    default:
      return "border-white/12 bg-white/[0.04] text-[#A1A1AA]";
  }
}

export function actionPriorityLabel(priority: ActionPriority): string {
  switch (priority) {
    case "NOW":
      return "NOW";
    case "NEXT":
      return "NEXT";
    default:
      return "MONITOR";
  }
}

export function getRecommendedActions(mitreId?: string | null, xaiActions?: string[]): string[] {
  if (xaiActions && xaiActions.length > 0) return xaiActions;
  if (mitreId && MITRE_PLAYBOOKS[mitreId]) return MITRE_PLAYBOOKS[mitreId];
  return [
    "Verify whether planned OT maintenance or engineering activity is underway on the target asset.",
    "Inspect the top deviating channels above against recent SNMP/ICMP/Syslog baselines.",
    "Check adjacent assets in the same IEC 62443 zone for correlated anomalies before isolating.",
  ];
}
