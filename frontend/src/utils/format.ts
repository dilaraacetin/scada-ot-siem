import type { IncidentStatus, Severity } from "../api/types";

const STATUS_LABELS: Record<string, string> = {
  ALL: "All",
  OPEN: "Open",
  INVESTIGATING: "Investigating",
  RESOLVED: "Resolved",
  FALSE_POSITIVE: "False Positive",
};

export function formatStatusLabel(status: IncidentStatus | string): string {
  return STATUS_LABELS[status.toUpperCase()] ?? status;
}

export function formatHits(count: number, noun = "hit"): string {
  return `${count} ${count === 1 ? noun : `${noun}s`}`;
}

export function parseUtcIso(iso?: string | null): Date | null {
  if (!iso) return null;
  const hasZone = /([Zz]|[+-]\d{2}:?\d{2})$/.test(iso);
  const d = new Date(hasZone ? iso : `${iso}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function isFutureTimestamp(iso?: string | null, nowMs = Date.now()): boolean {
  const d = parseUtcIso(iso);
  if (!d) return false;
  return d.getTime() > nowMs + 60_000;
}

export function formatRelativeTime(iso?: string | null, nowMs = Date.now()): string {
  const d = parseUtcIso(iso);
  if (!d) return "No data yet";
  const rawDiffSec = Math.floor((nowMs - d.getTime()) / 1000);
  if (rawDiffSec < -60) {
    return "Clock error (future)";
  }
  const diffSec = Math.max(0, rawDiffSec);
  if (diffSec < 15) return "Just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatDateTimeCompact(iso?: string | null): string {
  const d = parseUtcIso(iso);
  if (!d) return "—";
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

export function formatTimestamp(iso?: string | null): string {
  const d = parseUtcIso(iso);
  if (!d) return "—";
  return d.toISOString().slice(0, 19).replace("T", " ") + " UTC";
}

export function formatShortTime(iso?: string | null): string {
  const d = parseUtcIso(iso);
  if (!d) return "—";
  return d.toISOString().slice(11, 19) + " UTC";
}

export function formatDuration(firstIso?: string | null, lastIso?: string | null): string {
  const a = parseUtcIso(firstIso);
  const b = parseUtcIso(lastIso);
  if (!a || !b) return "—";
  const sec = Math.max(0, Math.round((b.getTime() - a.getTime()) / 1000));
  if (sec < 60) return "< 1m";
  const mins = Math.round(sec / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const rem = mins % 60;
  return rem > 0 ? `${hrs}h ${rem}m` : `${hrs}h`;
}

export function alertBannerGradient(severity?: Severity | string): string {
  switch ((severity ?? "").toUpperCase()) {
    case "CRITICAL":
      return "linear-gradient(90deg, #6E071B 0%, #B70C2C 38%, #F9103A 70%, #9E0A26 100%)";
    case "HIGH":
      return "linear-gradient(90deg, #5A1E0C 0%, #A93818 45%, #D9532F 75%, #7E2810 100%)";
    case "MEDIUM":
      return "linear-gradient(90deg, #3D2B08 0%, #7C5610 48%, #A17014 78%, #573C0B 100%)";
    default:
      return "linear-gradient(90deg, #162036 0%, #243659 50%, #1B2945 100%)";
  }
}
