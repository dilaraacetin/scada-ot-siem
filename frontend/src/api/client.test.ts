import { afterEach, describe, expect, it, vi } from "vitest";

import { SiemApiClient, buildWsUrl, severityBadgeClass } from "./client";

describe("SOC API client helpers", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("builds secure and insecure WebSocket URLs with encoded API key", () => {
    expect(buildWsUrl("http://localhost:8000", "key+1")).toBe("ws://localhost:8000/ws/live?api_key=key%2B1");
    expect(buildWsUrl("https://siem.plant.local/", "abc")).toBe("wss://siem.plant.local/ws/live?api_key=abc");
    expect(buildWsUrl("", "abc", { protocol: "https:", host: "soc.local" })).toBe(
      "wss://soc.local/ws/live?api_key=abc"
    );
  });

  it("maps severity levels to distinct visual classes", () => {
    expect(severityBadgeClass("CRITICAL")).toContain("#EF4444");
    expect(severityBadgeClass("HIGH")).toContain("#EAB308");
    expect(severityBadgeClass("MEDIUM")).toContain("white/[0.06]");
    expect(severityBadgeClass("LOW")).toContain("white/[0.03]");
  });

  it("sends X-API-Key header and extracts FastAPI error details", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ total: 1, items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    const client = new SiemApiClient("http://localhost:8000", "secret-key");
    const res = await client.getIncidents("OPEN", 25);
    expect(res.total).toBe(1);
    expect(fetchMock).toHaveBeenCalledWith(
      "http://localhost:8000/api/v1/incidents?limit=25&status=OPEN",
      expect.objectContaining({
        headers: expect.objectContaining({ "X-API-Key": "secret-key" }),
      })
    );

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Admin privileges required" }), { status: 403 })
    );
    await expect(client.resetState()).rejects.toThrow("Admin privileges required");
  });
});
