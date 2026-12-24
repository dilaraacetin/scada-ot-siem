import { describe, expect, it } from "vitest";

import {
  formatDateTimeCompact,
  formatDuration,
  formatHits,
  formatRelativeTime,
  formatStatusLabel,
  isFutureTimestamp,
  parseUtcIso,
} from "./format";

describe("SOC formatting utilities", () => {
  it("parses naive and zoned UTC ISO timestamps consistently", () => {
    const a = parseUtcIso("2026-06-15T10:30:00");
    const b = parseUtcIso("2026-06-15T10:30:00Z");
    expect(a).not.toBeNull();
    expect(b).not.toBeNull();
    expect(a?.getTime()).toBe(b?.getTime());
    expect(parseUtcIso("not-a-date")).toBeNull();
    expect(parseUtcIso(null)).toBeNull();
  });

  it("detects future clock skew and formats relative time windows", () => {
    const now = Date.UTC(2026, 5, 15, 12, 0, 0);
    expect(isFutureTimestamp("2026-06-15T12:05:00Z", now)).toBe(true);
    expect(formatRelativeTime("2026-06-15T12:05:00Z", now)).toBe("Clock error (future)");
    expect(formatRelativeTime("2026-06-15T11:59:55Z", now)).toBe("Just now");
    expect(formatRelativeTime("2026-06-15T11:59:20Z", now)).toBe("40s ago");
    expect(formatRelativeTime("2026-06-15T11:45:00Z", now)).toBe("15m ago");
    expect(formatRelativeTime("2026-06-15T09:00:00Z", now)).toBe("3h ago");
    expect(formatRelativeTime("2026-06-13T12:00:00Z", now)).toBe("2d ago");
  });

  it("formats durations, compact timestamps, hits, and status labels", () => {
    expect(formatDuration("2026-06-15T10:00:00Z", "2026-06-15T10:00:30Z")).toBe("< 1m");
    expect(formatDuration("2026-06-15T10:00:00Z", "2026-06-15T10:12:00Z")).toBe("12m");
    expect(formatDuration("2026-06-15T10:00:00Z", "2026-06-15T12:15:00Z")).toBe("2h 15m");
    expect(formatDateTimeCompact("2026-06-15T10:05:45")).toBe("2026-06-15 10:05 UTC");
    expect(formatHits(1)).toBe("1 hit");
    expect(formatHits(4, "correlated hit")).toBe("4 correlated hits");
    expect(formatStatusLabel("FALSE_POSITIVE")).toBe("False Positive");
  });
});
