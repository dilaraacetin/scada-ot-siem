import type { DeviceRecord, IncidentRecord, IncidentStatus, Severity } from "../../api/types";
import { parseUtcIso } from "../../utils/format";
import {
  type ActionPriority,
  TACTIC_KILLCHAIN_ORDER,
  computeActionPriority,
  formatZoneShort,
} from "../../utils/otGlossary";

export interface UndoBatch {
  label: string;
  restoreMap: Record<number, IncidentStatus>;
  ids: number[];
}

export interface AssetCaseGroup {
  key: string;
  deviceId: number | null;
  deviceName: string;
  zone: string;
  criticality: string;
  highestSeverity: Severity;
  priority: ActionPriority;
  riskScore: number;
  incidents: IncidentRecord[];
  chronologicalStages: IncidentRecord[];
  totalHits: number;
  firstSeen: string;
  lastSeen: string;
  openCount: number;
  hasSimulated: boolean;
}

export const STATUS_FILTERS = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE", "ALL"] as const;
export const SEVERITY_FILTERS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
export const CRITICALITY_BONUS: Record<string, number> = { critical: 60, high: 35, medium: 15, low: 0 };

export const CLOSURE_PRESETS = [
  "Confirmed benign operational baseline",
  "Scheduled OT maintenance window",
  "Controlled simulation drill verified",
  "Duplicate alert already investigated",
];

export const DETECTION_SOURCE_BADGES: Record<string, { text: string; cls: string }> = {
  HYBRID: {
    text: "Hybrid: Rule + ML",
    cls: "border-[#22C55E]/40 bg-[#22C55E]/12 text-[#86EFAC]",
  },
  CONDUIT: {
    text: "IEC 62443 Conduit Violation",
    cls: "border-[#F9103A]/50 bg-[#F9103A]/15 text-[#FFD6DE]",
  },
  RULE: {
    text: "Signature Rule",
    cls: "border-[#EAB308]/40 bg-[#EAB308]/12 text-[#FEF08A]",
  },
  ML: {
    text: "ML Anomaly",
    cls: "border-[#38BDF8]/40 bg-[#38BDF8]/12 text-[#E0F2FE]",
  },
};

export function computeRiskPriority(inc: IncidentRecord, deviceCriticality: string): number {
  const sevWeight = (SEVERITY_RANK[inc.severity] ?? 1) * 100;
  const critBonus = CRITICALITY_BONUS[deviceCriticality.toLowerCase()] ?? 15;
  const statusBonus = inc.status === "OPEN" ? 25 : inc.status === "INVESTIGATING" ? 15 : 0;
  return sevWeight + critBonus + statusBonus;
}

export function filterAndSortIncidents(
  incidents: IncidentRecord[],
  deviceById: Map<number, DeviceRecord>,
  options: { statusFilter: string; severityFilter: string; search: string; sortMode: "risk" | "newest" }
): IncidentRecord[] {
  const q = options.search.trim().toLowerCase();
  const list = incidents.filter((i) => {
    if (options.statusFilter !== "ALL" && i.status !== options.statusFilter) return false;
    if (options.severityFilter !== "ALL" && i.severity !== options.severityFilter) return false;
    if (!q) return true;
    const zoneShort = formatZoneShort(i.affected_zone);
    const hay = `${i.id} ${i.attack_type} ${i.affected_device_name} ${i.affected_zone} ${zoneShort} ${i.mitre_id} ${i.mitre_name} ${i.protocol} ${i.is_simulated ? "simulated" : ""}`.toLowerCase();
    return hay.includes(q);
  });

  return [...list].sort((a, b) => {
    if (options.sortMode === "risk") {
      const critA = a.affected_device_id ? deviceById.get(a.affected_device_id)?.criticality ?? "medium" : "medium";
      const critB = b.affected_device_id ? deviceById.get(b.affected_device_id)?.criticality ?? "medium" : "medium";
      const diff = computeRiskPriority(b, critB) - computeRiskPriority(a, critA);
      if (diff !== 0) return diff;
    }
    const ta = parseUtcIso(a.last_seen)?.getTime() ?? 0;
    const tb = parseUtcIso(b.last_seen)?.getTime() ?? 0;
    return tb - ta || b.id - a.id;
  });
}

export function groupAssetChains(
  incidents: IncidentRecord[],
  deviceById: Map<number, DeviceRecord>,
  sortMode: "risk" | "newest"
): AssetCaseGroup[] {
  const buckets = new Map<string, IncidentRecord[]>();
  for (const inc of incidents) {
    const key =
      inc.affected_device_id !== null
        ? `dev:${inc.affected_device_id}`
        : `name:${inc.affected_device_name || "Unknown"}`;
    const arr = buckets.get(key) ?? [];
    arr.push(inc);
    buckets.set(key, arr);
  }

  const groups: AssetCaseGroup[] = [];
  for (const [key, items] of buckets.entries()) {
    const lead = items[0];
    const dev = lead.affected_device_id ? deviceById.get(lead.affected_device_id) : undefined;
    const criticality = dev?.criticality ?? "medium";

    let highestSeverity: Severity = "LOW";
    let maxRisk = 0;
    let totalHits = 0;
    let openCount = 0;
    let hasSimulated = false;
    let firstSeen = items[0].first_seen;
    let lastSeen = items[0].last_seen;

    for (const it of items) {
      if ((SEVERITY_RANK[it.severity] ?? 0) > (SEVERITY_RANK[highestSeverity] ?? 0)) {
        highestSeverity = it.severity;
      }
      maxRisk = Math.max(maxRisk, computeRiskPriority(it, criticality));
      totalHits += it.hit_count;
      if (it.status === "OPEN") openCount += 1;
      if (it.is_simulated) hasSimulated = true;
      if ((parseUtcIso(it.first_seen)?.getTime() ?? 0) < (parseUtcIso(firstSeen)?.getTime() ?? 0)) {
        firstSeen = it.first_seen;
      }
      if ((parseUtcIso(it.last_seen)?.getTime() ?? 0) > (parseUtcIso(lastSeen)?.getTime() ?? 0)) {
        lastSeen = it.last_seen;
      }
    }

    const chronologicalStages = [...items].sort((a, b) => {
      const ta = parseUtcIso(a.first_seen)?.getTime() ?? 0;
      const tb = parseUtcIso(b.first_seen)?.getTime() ?? 0;
      if (ta !== tb) return ta - tb;
      const oa = TACTIC_KILLCHAIN_ORDER[a.mitre_tactic] ?? 99;
      const ob = TACTIC_KILLCHAIN_ORDER[b.mitre_tactic] ?? 99;
      return oa - ob;
    });

    groups.push({
      key,
      deviceId: lead.affected_device_id,
      deviceName: lead.affected_device_name || "Unknown Asset",
      zone: lead.affected_zone || dev?.zone || "",
      criticality,
      highestSeverity,
      priority: computeActionPriority(highestSeverity, criticality, dev?.critical_cve_count ?? 0),
      riskScore: maxRisk,
      incidents: items,
      chronologicalStages,
      totalHits,
      firstSeen,
      lastSeen,
      openCount,
      hasSimulated,
    });
  }

  return groups.sort((a, b) => {
    if (sortMode === "risk" && b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    const ta = parseUtcIso(a.lastSeen)?.getTime() ?? 0;
    const tb = parseUtcIso(b.lastSeen)?.getTime() ?? 0;
    return tb - ta;
  });
}

export function getUniqueKillChainStages(stages: IncidentRecord[]): IncidentRecord[] {
  const unique: IncidentRecord[] = [];
  for (const st of stages) {
    if (unique.length === 0 || unique[unique.length - 1].attack_type !== st.attack_type) {
      unique.push(st);
    }
  }
  return unique;
}
