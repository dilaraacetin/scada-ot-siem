import { describe, expect, it } from "vitest";

import type { DeviceRecord, IncidentRecord } from "../../api/types";
import {
  computeRiskPriority,
  filterAndSortIncidents,
  getUniqueKillChainStages,
  groupAssetChains,
} from "./incidentUtils";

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
    last_latency_ms: 2.1,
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
    peak_score: 2.4,
    threshold: 1.0,
    hit_count: 3,
    first_seen: "2026-06-15T10:00:00",
    last_seen: "2026-06-15T10:05:00",
    updated_at: "2026-06-15T10:05:00",
    analyst_notes: "",
    is_simulated: false,
    detection_source: "HYBRID",
    xai: {
      method: "reconstruction",
      model: "ensemble",
      risk_level: "HIGH",
      primary_device_id: 1,
      primary_device_name: "AS-Terfi 1 SIMATIC S7-1200",
      primary_zone: "Zone-L1-Wastewater-Pump1",
      top_features: [],
      model_context: {},
      summary: "Test summary",
    },
    cef: "CEF:0|...",
    ...overrides,
  };
}

describe("incidentUtils", () => {
  const devices = new Map<number, DeviceRecord>([
    [1, makeDevice({ id: 1, criticality: "critical", critical_cve_count: 1 })],
    [2, makeDevice({ id: 2, name: "IS-Depo Switch", criticality: "low", critical_cve_count: 0 })],
  ]);

  it("ranks CRITICAL/OPEN on critical PLC above HIGH/RESOLVED on low-criticality device", () => {
    const a = makeIncident({ id: 1, severity: "CRITICAL", status: "OPEN" });
    const b = makeIncident({ id: 2, severity: "HIGH", status: "RESOLVED" });
    expect(computeRiskPriority(a, "critical")).toBeGreaterThan(computeRiskPriority(b, "low"));
  });

  it("filters by status, severity, and short zone search term, sorting by risk priority", () => {
    const incs = [
      makeIncident({ id: 10, severity: "MEDIUM", affected_device_id: 2, affected_device_name: "IS-Depo Switch" }),
      makeIncident({ id: 11, severity: "CRITICAL", affected_device_id: 1 }),
      makeIncident({ id: 12, status: "RESOLVED", severity: "CRITICAL", affected_device_id: 1 }),
    ];
    const openByRisk = filterAndSortIncidents(incs, devices, {
      statusFilter: "OPEN",
      severityFilter: "ALL",
      search: "",
      sortMode: "risk",
    });
    expect(openByRisk.map((i) => i.id)).toEqual([11, 10]);

    const searched = filterAndSortIncidents(incs, devices, {
      statusFilter: "ALL",
      severityFilter: "CRITICAL",
      search: "ww-pump 1",
      sortMode: "newest",
    });
    expect(searched.map((i) => i.id)).toEqual([12, 11]);
  });

  it("groups incidents into chronological asset attack chains and deduplicates consecutive stages", () => {
    const incs = [
      makeIncident({
        id: 2,
        attack_type: "Modbus Write Command Anomaly",
        mitre_id: "T0855",
        mitre_tactic: "Impair Process Control",
        severity: "CRITICAL",
        hit_count: 5,
        first_seen: "2026-06-15T10:10:00",
        last_seen: "2026-06-15T10:15:00",
      }),
      makeIncident({
        id: 1,
        attack_type: "SNMP Traffic Spike",
        mitre_id: "T0846",
        mitre_tactic: "Discovery",
        severity: "HIGH",
        hit_count: 2,
        first_seen: "2026-06-15T10:00:00",
        last_seen: "2026-06-15T10:02:00",
      }),
      makeIncident({
        id: 3,
        attack_type: "Modbus Write Command Anomaly",
        mitre_id: "T0855",
        mitre_tactic: "Impair Process Control",
        severity: "CRITICAL",
        hit_count: 4,
        first_seen: "2026-06-15T10:16:00",
        last_seen: "2026-06-15T10:20:00",
      }),
    ];

    const chains = groupAssetChains(incs, devices, "risk");
    expect(chains).toHaveLength(1);
    expect(chains[0].totalHits).toBe(11);
    expect(chains[0].highestSeverity).toBe("CRITICAL");
    expect(chains[0].priority).toBe("NOW");
    expect(chains[0].chronologicalStages.map((s) => s.id)).toEqual([1, 2, 3]);

    const unique = getUniqueKillChainStages(chains[0].chronologicalStages);
    expect(unique.map((s) => s.attack_type)).toEqual([
      "SNMP Traffic Spike",
      "Modbus Write Command Anomaly",
    ]);
  });
});
