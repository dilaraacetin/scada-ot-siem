import { describe, expect, it } from "vitest";

import { buildWsUrl, severityBadgeClass } from "./client";

describe("SOC API client helpers", () => {
  it("builds secure and insecure WebSocket URLs with encoded API key", () => {
    expect(buildWsUrl("http://localhost:8000", "key+1")).toBe("ws://localhost:8000/ws/live?api_key=key%2B1");
    expect(buildWsUrl("https://siem.plant.local/", "abc")).toBe("wss://siem.plant.local/ws/live?api_key=abc");
    expect(buildWsUrl("", "abc", { protocol: "https:", host: "soc.local" })).toBe(
      "wss://soc.local/ws/live?api_key=abc"
    );
  });

  it("maps severity levels to distinct visual classes", () => {
    expect(severityBadgeClass("CRITICAL")).toContain("#F9103A");
    expect(severityBadgeClass("HIGH")).toContain("#F96246");
    expect(severityBadgeClass("MEDIUM")).toContain("#FFEBB9");
    expect(severityBadgeClass("LOW")).toContain("white/5");
  });
});
