import { describe, expect, it } from "vitest";

import { buildSearchFromRoute, isValidTab, parseRouteFromSearch } from "./urlState";

describe("urlState routing helpers", () => {
  it("parses default overview route and rejects unknown tabs or invalid incident ids", () => {
    expect(parseRouteFromSearch("")).toEqual({ tab: "overview", sub: "", incidentId: null, zone: "ALL" });
    expect(parseRouteFromSearch("?tab=invalid&incident=-5")).toEqual({
      tab: "overview",
      sub: "",
      incidentId: null,
      zone: "ALL",
    });
    expect(isValidTab("infrastructure")).toBe(true);
    expect(isValidTab("lab")).toBe(true);
    expect(isValidTab("unknown")).toBe(false);
  });

  it("supports sub-tabs, deep-link URLs, and legacy tab aliases", () => {
    expect(parseRouteFromSearch("?tab=incidents&incident=42")).toEqual({
      tab: "incidents",
      sub: "queue",
      incidentId: 42,
      zone: "ALL",
    });
    expect(parseRouteFromSearch("?tab=infrastructure&sub=vulnerabilities")).toEqual({
      tab: "infrastructure",
      sub: "vulnerabilities",
      incidentId: null,
      zone: "ALL",
    });
    expect(parseRouteFromSearch("?tab=assets&zone=Zone-L1-Wastewater-Pump1")).toEqual({
      tab: "infrastructure",
      sub: "inventory",
      incidentId: null,
      zone: "Zone-L1-Wastewater-Pump1",
    });
    expect(parseRouteFromSearch("?tab=simulator")).toEqual({
      tab: "lab",
      sub: "simulator",
      incidentId: null,
      zone: "ALL",
    });

    expect(buildSearchFromRoute({ tab: "overview", sub: "", incidentId: null, zone: "ALL" })).toBe("");
    expect(buildSearchFromRoute({ tab: "incidents", sub: "suppressions", incidentId: null, zone: "ALL" })).toBe(
      "?tab=incidents&sub=suppressions"
    );
    expect(
      buildSearchFromRoute({
        tab: "infrastructure",
        sub: "inventory",
        incidentId: 42,
        zone: "Zone-L1-Wastewater-Pump1",
      })
    ).toBe("?tab=infrastructure&zone=Zone-L1-Wastewater-Pump1");
  });
});
