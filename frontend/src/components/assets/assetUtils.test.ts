import { describe, expect, it } from "vitest";

import type { DeviceRecord, IncidentRecord } from "../../api/types";
import { computeAssetRisk, computeDeviceStats, filterDevices } from "./assetUtils";

function makeDevice(overrides: Partial<DeviceRecord> = {}): DeviceRecord {
  return {
    id: 1,
    name: "AS-Terfi 1 SIMATIC S7-1200",
    ip_address: "192.168.41.10",
    device_type: "plc",
    station_name: "AS-Terfi 1",
    zone: "Zone-L1-Wastewater-Pump1",
    conduit: "Conduit-WW-Remote1",
    security_level: "SL-3",
    criticality: "critical",
    vendor: "Siemens",
    firmware_version: "v4.4.1",
    advisories: [],
    critical_cve_count: 1,
    is_reachable: true,
    last_latency_ms: 2.0,
    ...overrides,
  };
}

function makeIncident(overrides: Partial<IncidentRecord> = {}): IncidentRecord {
  return {
    id: 1,
    status: "OPEN",
    severity: "HIGH",
    model: "ensemble",
    attack_type: "SNMP Traffic Spike",
    protocol: "SNMP",
    affected_device_id: 1,
    affected_device_name: "AS-Terfi 1 SIMATIC S7-1200",
    affected_zone: "Zone-L1-Wastewater-Pump1",
    mitre_id: "T0846",
    mitre_name: "Remote System Discovery",
    mitre_tactic: "Discovery",
    peak_score: 2.1,
    threshold: 1.0,
    hit_count: 2,
    first_seen: "2026-06-15T10:00:00",
    last_seen: "2026-06-15T10:02:00",
    updated_at: "2026-06-15T10:02:00",
    analyst_notes: "",
    is_simulated: false,
    detection_source: "ML",
    xai: {
      method: "reconstruction",
      model: "ensemble",
      risk_level: "HIGH",
      primary_device_id: 1,
      primary_device_name: "AS-Terfi 1 SIMATIC S7-1200",
      primary_zone: "Zone-L1-Wastewater-Pump1",
      top_features: [],
      model_context: {},
      summary: "",
    },
    cef: "",
    ...overrides,
  };
}

describe("assetUtils", () => {
  it("aggregates open incident counts and highest active severity per device", () => {
    const stats = computeDeviceStats([
      makeIncident({ id: 1, status: "OPEN", severity: "MEDIUM", last_seen: "2026-06-15T10:00:00" }),
      makeIncident({ id: 2, status: "INVESTIGATING", severity: "CRITICAL", last_seen: "2026-06-15T10:10:00" }),
      makeIncident({ id: 3, status: "RESOLVED", severity: "CRITICAL", last_seen: "2026-06-15T10:20:00" }),
    ]);
    const d1 = stats.get(1);
    expect(d1?.openCount).toBe(2);
    expect(d1?.totalCount).toBe(3);
    expect(d1?.highestSeverity).toBe("CRITICAL");
    expect(d1?.lastAlertAt).toBe("2026-06-15T10:20:00");
  });

  it("computes device risk accurately across unreachable, alerting, calibrating, and normal states", () => {
    expect(computeAssetRisk(makeDevice({ is_reachable: false }), undefined, false).label).toBe("CRITICAL");
    const stats = computeDeviceStats([makeIncident({ severity: "HIGH" })]);
    expect(computeAssetRisk(makeDevice(), stats.get(1), false).label).toBe("HIGH");
    expect(computeAssetRisk(makeDevice(), undefined, true).label).toBe("UNKNOWN");
    expect(computeAssetRisk(makeDevice(), undefined, false).label).toBe("NORMAL");
  });

  it("filters devices by zone and short zone search term", () => {
    const devs = [
      makeDevice({ id: 1, zone: "Zone-L1-Wastewater-Pump1" }),
      makeDevice({ id: 13, name: "IS-Aritma PLC", ip_address: "192.168.31.10", zone: "Zone-L2-Potable-Plant" }),
    ];
    expect(filterDevices(devs, "Zone-L2-Potable-Plant", "")).toHaveLength(1);
    expect(filterDevices(devs, "ALL", "dw-plant").map((d) => d.id)).toEqual([13]);
  });
});
