import { severityBadgeClass } from "../../api/client";
import type { DeviceRecord, IncidentRecord, Severity } from "../../api/types";
import { parseUtcIso } from "../../utils/format";
import { formatZoneShort } from "../../utils/otGlossary";

export interface MuteTarget {
  ruleType: "maintenance_zone" | "maintenance_device";
  label: string;
  zone: string;
  deviceId?: number;
}

export interface DeviceIncidentStats {
  openCount: number;
  totalCount: number;
  highestSeverity: Severity | null;
  lastAlertAt: string | null;
  incidents: IncidentRecord[];
}

export const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
export const MUTE_DURATIONS = [15, 30, 60, 240, 480];
export const MUTE_REASON_PRESETS = [
  "Planned PLC firmware / logic update",
  "Switch or cabling maintenance",
  "Sensor calibration window",
  "Authorized OT commissioning test",
];

export function computeDeviceStats(incidents: IncidentRecord[]): Map<number, DeviceIncidentStats> {
  const map = new Map<number, DeviceIncidentStats>();
  for (const inc of incidents) {
    if (inc.affected_device_id === null) continue;
    const cur = map.get(inc.affected_device_id) ?? {
      openCount: 0,
      totalCount: 0,
      highestSeverity: null,
      lastAlertAt: null,
      incidents: [],
    };
    cur.totalCount += 1;
    cur.incidents.push(inc);
    if (inc.status === "OPEN" || inc.status === "INVESTIGATING") {
      cur.openCount += 1;
      if (
        cur.highestSeverity === null ||
        (SEVERITY_RANK[inc.severity] ?? 0) > (SEVERITY_RANK[cur.highestSeverity] ?? 0)
      ) {
        cur.highestSeverity = inc.severity;
      }
    }
    if (
      !cur.lastAlertAt ||
      (parseUtcIso(inc.last_seen)?.getTime() ?? 0) > (parseUtcIso(cur.lastAlertAt)?.getTime() ?? 0)
    ) {
      cur.lastAlertAt = inc.last_seen;
    }
    map.set(inc.affected_device_id, cur);
  }
  return map;
}

export function filterDevices(
  devices: DeviceRecord[],
  zoneFilter: string,
  search: string
): DeviceRecord[] {
  const q = search.trim().toLowerCase();
  return devices.filter((d) => {
    if (zoneFilter !== "ALL" && d.zone !== zoneFilter) return false;
    if (!q) return true;
    const zShort = formatZoneShort(d.zone);
    return `${d.name} ${d.ip_address} ${d.device_type} ${d.zone} ${zShort} ${d.conduit}`
      .toLowerCase()
      .includes(q);
  });
}

export function computeAssetRisk(
  dev: DeviceRecord,
  stats: DeviceIncidentStats | undefined,
  calibrationMode: boolean
): { label: string; badge: string } {
  if (!dev.is_reachable) {
    return { label: "CRITICAL", badge: severityBadgeClass("CRITICAL") };
  }
  if (stats?.highestSeverity) {
    return { label: stats.highestSeverity, badge: severityBadgeClass(stats.highestSeverity) };
  }
  if (calibrationMode) {
    return { label: "UNKNOWN", badge: "border-white/15 bg-white/6 text-[#D4D4D8]" };
  }
  return { label: "NORMAL", badge: "border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]" };
}
