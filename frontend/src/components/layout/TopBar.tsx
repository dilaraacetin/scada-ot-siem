import {
  AlertTriangle,
  Clock,
  FlaskConical,
  PanelLeftOpen,
  Search,
  Server,
  ShieldAlert,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import type { AnomalyStatus, DeviceRecord, IncidentRecord } from "../../api/types";
import { alertBannerGradient } from "../../utils/format";
import { formatZoneShort } from "../../utils/otGlossary";

interface AlertBannerProps {
  incident: IncidentRecord | null;
  dismissed: boolean;
  onInspect: (id: number) => void;
  onDismiss: () => void;
}

export function CriticalAlertBanner({ incident, dismissed, onInspect, onDismiss }: AlertBannerProps) {
  if (dismissed || !incident) return null;

  return (
    <div
      className="relative flex shrink-0 items-center justify-center gap-3 px-10 py-1.5 text-xs font-medium text-[#FAFAFA]"
      style={{ background: alertBannerGradient(incident.severity) }}
    >
      <span className="inline-flex items-center gap-2 truncate">
        {incident.is_simulated && (
          <span className="shrink-0 rounded bg-black/40 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#E4E4E7]">
            SIMULATED
          </span>
        )}
        <span className="font-semibold text-[#FCA5A5]">CRITICAL OT Alert:</span>
        <span className="truncate">
          #{incident.id} {incident.attack_type} on {incident.affected_device_name || "SCADA Zone"} · MITRE{" "}
          {incident.mitre_id}
        </span>
      </span>
      <button
        onClick={() => onInspect(incident.id)}
        className="shrink-0 font-semibold text-[#FAFAFA] underline-offset-4 hover:underline"
      >
        Inspect →
      </button>
      <button
        onClick={onDismiss}
        aria-label="Dismiss alert bar"
        className="absolute right-3 rounded p-1 text-white/75 transition hover:bg-black/25 hover:text-white"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

interface TopBarProps {
  sidebarOpen: boolean;
  error: string;
  status: AnomalyStatus | null;
  devices: DeviceRecord[];
  incidents: IncidentRecord[];
  onExpandSidebar: () => void;
  onSelectIncident: (id: number) => void;
  onSelectZone: (zone: string) => void;
}

export function TopBar({
  sidebarOpen,
  error,
  status,
  devices,
  incidents,
  onExpandSidebar,
  onSelectIncident,
  onSelectZone,
}: TopBarProps) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
        setOpen(true);
      } else if (e.key === "Escape") {
        setOpen(false);
        inputRef.current?.blur();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onClickOutside);
    return () => document.removeEventListener("mousedown", onClickOutside);
  }, []);

  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { incidents: [] as IncidentRecord[], devices: [] as DeviceRecord[] };
    const matchedIncidents = incidents
      .filter((i) =>
        `${i.id} ${i.attack_type} ${i.affected_device_name} ${i.mitre_id} ${formatZoneShort(i.affected_zone)}`
          .toLowerCase()
          .includes(q)
      )
      .slice(0, 4);
    const matchedDevices = devices
      .filter((d) =>
        `${d.name} ${d.ip_address} ${d.zone} ${formatZoneShort(d.zone)} ${d.firmware_version} ${(d.advisories ?? []).map((a) => a.cve_id).join(" ")}`
          .toLowerCase()
          .includes(q)
      )
      .slice(0, 4);
    return { incidents: matchedIncidents, devices: matchedDevices };
  }, [query, incidents, devices]);

  const hasResults = searchResults.incidents.length > 0 || searchResults.devices.length > 0;
  const isCalibrating = Boolean(status?.calibration_mode);
  const activeModelUpper = (status?.active_model ?? "ensemble").toUpperCase();
  const totalScores = status?.total_scores ?? 0;
  const calTarget = status?.auto_calibration_target ?? 180;

  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-white/[0.08] bg-[#09090B] px-6">
      <div className="flex min-w-0 flex-1 items-center gap-3">
        {!sidebarOpen && (
          <button
            onClick={onExpandSidebar}
            className="rounded-md border border-white/10 p-1.5 text-[#A1A1AA] transition hover:text-[#FAFAFA]"
            title="Expand sidebar"
          >
            <PanelLeftOpen className="h-4 w-4" />
          </button>
        )}

        <div ref={containerRef} className="relative w-full max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#71717A]" />
          <input
            ref={inputRef}
            value={query}
            onFocus={() => setOpen(true)}
            onChange={(e) => {
              setQuery(e.target.value);
              setOpen(true);
            }}
            placeholder="Search PLC, IP, zone, MITRE, CVE..."
            className="w-full min-w-[200px] rounded-lg border border-white/[0.09] bg-[#111114] py-1.5 pl-9 pr-12 text-xs text-[#FAFAFA] placeholder-[#71717A] transition focus:border-white/30 focus:outline-none"
          />
          <kbd className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#71717A]">
            ⌘K
          </kbd>

          {open && query.trim().length > 0 && (
            <div className="absolute left-0 right-0 top-full z-40 mt-1.5 overflow-hidden rounded-xl border border-white/12 bg-[#111114] shadow-2xl">
              {!hasResults ? (
                <div className="px-4 py-3 text-xs text-[#71717A]">
                  No OT assets, CVEs, or incidents match &ldquo;{query}&rdquo;.
                </div>
              ) : (
                <div className="divide-y divide-white/[0.06]">
                  {searchResults.incidents.length > 0 && (
                    <div className="p-2">
                      <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                        Incidents
                      </div>
                      {searchResults.incidents.map((inc) => (
                        <button
                          key={inc.id}
                          onClick={() => {
                            onSelectIncident(inc.id);
                            setQuery("");
                            setOpen(false);
                          }}
                          className="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs text-[#E4E4E7] hover:bg-white/[0.05]"
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#EF4444]" />
                            <span className="truncate">
                              <span className="font-mono text-[#FAFAFA]">#{inc.id}</span> {inc.attack_type}
                            </span>
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-[#71717A]">
                            {inc.mitre_id}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}

                  {searchResults.devices.length > 0 && (
                    <div className="p-2">
                      <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                        OT Assets &amp; Zones
                      </div>
                      {searchResults.devices.map((dev) => (
                        <button
                          key={dev.id}
                          onClick={() => {
                            onSelectZone(dev.zone);
                            setQuery("");
                            setOpen(false);
                          }}
                          className="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs text-[#E4E4E7] hover:bg-white/[0.05]"
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <Server className="h-3.5 w-3.5 shrink-0 text-[#A1A1AA]" />
                            <span className="truncate">{dev.name}</span>
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-[#A1A1AA]">
                            {dev.ip_address}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2 text-[11px]">
        {error && (
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/12 px-2.5 py-1 text-[#FCA5A5]">
            <AlertTriangle className="h-3.5 w-3.5" />
            {error}
          </span>
        )}

        <span className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#111114] px-2.5 py-1 font-medium text-[#E4E4E7]">
          {isCalibrating ? (
            <>
              <Clock className="h-3 w-3 text-[#EAB308]" />
              Calibrating {activeModelUpper} ({totalScores}/{calTarget})
            </>
          ) : (
            <>
              <span className="h-1.5 w-1.5 rounded-full bg-[#22C55E]" />
              {activeModelUpper} Active
            </>
          )}
        </span>

        <span
          title={
            status?.project_mode === "lab"
              ? "Live SNMP, ICMP, and Syslog telemetry from lab OT assets"
              : "Realistic AR(1) synthetic OT telemetry generator"
          }
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#111114] px-2.5 py-1 font-medium text-[#A1A1AA]"
        >
          <FlaskConical className="h-3 w-3 text-[#71717A]" />
          {status?.project_mode === "lab" ? "Live Lab" : "Synthetic"}
        </span>
      </div>
    </header>
  );
}
