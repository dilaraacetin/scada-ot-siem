import { describe, expect, it } from "vitest";

import {
  computeActionPriority,
  formatBaselineMultiple,
  formatZoneFull,
  formatZoneShort,
  getFeatureMeta,
  getRecommendedActions,
} from "./otGlossary";

describe("otGlossary utilities", () => {
  it("computes Dragos-style NOW / NEXT / MONITOR action priority accurately", () => {
    // CRITICAL always triggers NOW
    expect(computeActionPriority("CRITICAL", "low", 0)).toBe("NOW");
    // Unpatched critical CVE elevates HIGH or MEDIUM alerts to NOW
    expect(computeActionPriority("HIGH", "medium", 1)).toBe("NOW");
    expect(computeActionPriority("MEDIUM", "low", 2)).toBe("NOW");
    // HIGH on critical OT controller triggers NOW
    expect(computeActionPriority("HIGH", "critical", 0)).toBe("NOW");
    // HIGH on non-critical asset or MEDIUM on high/critical asset triggers NEXT
    expect(computeActionPriority("HIGH", "medium", 0)).toBe("NEXT");
    expect(computeActionPriority("MEDIUM", "high", 0)).toBe("NEXT");
    // LOW or MEDIUM on low-criticality asset without CVEs stays MONITOR
    expect(computeActionPriority("LOW", "critical", 1)).toBe("MONITOR");
    expect(computeActionPriority("MEDIUM", "low", 0)).toBe("MONITOR");
  });

  it("formats canonical IEC 62443 zone short and full names with fallback", () => {
    expect(formatZoneShort("Zone-L1-Wastewater-Pump1")).toBe("WW-Pump 1");
    expect(formatZoneFull("Zone-L2-Potable-Plant")).toBe("DW-Plant (Potable Water Treatment Plant)");
    expect(formatZoneShort("Zone-L2-Custom-Station")).toBe("Custom-Station");
    expect(formatZoneShort(null)).toBe("Unknown Zone");
  });

  it("formats baseline multiples for normal, reduced, and zero-baseline deviations", () => {
    const spike = formatBaselineMultiple(150, 50);
    expect(spike.direction).toBe("above");
    expect(spike.display).toBe("3.00×");

    const drop = formatBaselineMultiple(25, 100);
    expect(drop.direction).toBe("below");
    expect(drop.display).toBe("0.25×");

    const fromZero = formatBaselineMultiple(18, 0.01);
    expect(fromZero.direction).toBe("new");
    expect(fromZero.display).toBe("+18 vs 0");
  });

  it("resolves feature metadata and MITRE OT playbooks with XAI override", () => {
    expect(getFeatureMeta("snmp_setreq")).toEqual({
      label: "SNMP / Control Write Requests",
      unit: "reqs/min",
    });
    expect(getFeatureMeta("custom_metric")).toEqual({ label: "custom_metric", unit: "" });

    expect(getRecommendedActions("T0855")).toHaveLength(3);
    expect(getRecommendedActions("T0855", ["Custom action 1"])).toEqual(["Custom action 1"]);
    expect(getRecommendedActions("UNKNOWN")).toHaveLength(3);
  });
});
