import { ArrowLeft, ArrowUpRight } from "lucide-react";
import { useMemo, useState } from "react";

import type { DeviceRecord, IncidentRecord, ModelName } from "../api/types";
import { formatHits } from "../utils/format";
import { InfoTip } from "./InfoTip";

interface Props {
  devices: DeviceRecord[];
  incidents: IncidentRecord[];
  activeModel: ModelName;
  totalScores: number;
  calibrationMode: boolean;
  calibrationTarget: number;
  wsConnected: boolean;
  streamPaused: boolean;
  onOpenZoneAssets?: (zone: string) => void;
  onInspectIncident?: (incidentId: number) => void;
}

interface ZoneNode {
  zone: string;
  short: string;
  plant: "Wastewater" | "Potable";
  x: number;
  y: number;
  sl: string;
}

const ZONE_LAYOUT: ZoneNode[] = [
  { zone: "Zone-L1-Wastewater-Pump1", short: "WW-Pump 1", plant: "Wastewater", x: 106, y: 58, sl: "SL-3" },
  { zone: "Zone-L1-Wastewater-Pump2", short: "WW-Pump 2", plant: "Wastewater", x: 106, y: 142, sl: "SL-3" },
  { zone: "Zone-L2-Wastewater-Plant", short: "WW-Plant", plant: "Wastewater", x: 244, y: 100, sl: "SL-3" },
  { zone: "Zone-L2-Potable-Plant", short: "DW-Plant", plant: "Potable", x: 456, y: 100, sl: "SL-3" },
  { zone: "Zone-L1-Potable-Pump1", short: "DW-Pump 1", plant: "Potable", x: 594, y: 48, sl: "SL-3" },
  { zone: "Zone-L1-Potable-Pump2", short: "DW-Pump 2", plant: "Potable", x: 594, y: 112, sl: "SL-3" },
  { zone: "Zone-L1-Potable-Reservoir", short: "DW-Reservoir", plant: "Potable", x: 594, y: 174, sl: "SL-2" },
];

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

const HEAT_SEGMENTS = [
  "#F9103A",
  "#F9273D",
  "#F94442",
  "#F96246",
  "#FA845E",
  "#FBB182",
  "#FCD4A0",
  "#FFEBB9",
  "#474D5C",
  "#272B36",
];

export function ZoneTopologyMap({
  devices,
  incidents,
  activeModel,
  totalScores,
  calibrationMode,
  calibrationTarget,
  wsConnected,
  streamPaused,
  onOpenZoneAssets,
  onInspectIncident,
}: Props) {
  const [selectedZone, setSelectedZone] = useState<string>("ALL");

  const statsByZone = useMemo(() => {
    const map: Record<
      string,
      { assets: number; alerts: number; openIncidents: number; highestSeverity: string | null; peak: number; up: number }
    > = {};
    for (const z of ZONE_LAYOUT) {
      map[z.zone] = { assets: 0, alerts: 0, openIncidents: 0, highestSeverity: null, peak: 0, up: 0 };
    }
    for (const d of devices) {
      if (!map[d.zone]) {
        map[d.zone] = { assets: 0, alerts: 0, openIncidents: 0, highestSeverity: null, peak: 0, up: 0 };
      }
      map[d.zone].assets += 1;
      if (d.is_reachable) map[d.zone].up += 1;
    }
    for (const inc of incidents) {
      const z = inc.affected_zone;
      if (z && map[z]) {
        map[z].alerts += inc.hit_count;
        map[z].peak = Math.max(map[z].peak, inc.peak_score);
        if (inc.status === "OPEN" || inc.status === "INVESTIGATING") {
          map[z].openIncidents += 1;
          const prev = map[z].highestSeverity;
          if (!prev || (SEV_RANK[inc.severity] ?? 0) > (SEV_RANK[prev] ?? 0)) {
            map[z].highestSeverity = inc.severity;
          }
        }
      }
    }
    return map;
  }, [devices, incidents]);

  const totalAlerts = Object.values(statsByZone).reduce((acc, s) => acc + s.alerts, 0);

  const rankedZones = useMemo(() => {
    return [...ZONE_LAYOUT]
      .map((z) => ({
        ...z,
        ...(statsByZone[z.zone] ?? {
          assets: 4,
          alerts: 0,
          openIncidents: 0,
          highestSeverity: null,
          peak: 0,
          up: 4,
        }),
      }))
      .sort(
        (a, b) =>
          (SEV_RANK[b.highestSeverity ?? ""] ?? 0) - (SEV_RANK[a.highestSeverity ?? ""] ?? 0) ||
          b.openIncidents - a.openIncidents ||
          b.alerts - a.alerts ||
          a.short.localeCompare(b.short)
      );
  }, [statsByZone]);

  const selectedDevices = useMemo(
    () => (selectedZone === "ALL" ? [] : devices.filter((d) => d.zone === selectedZone)),
    [devices, selectedZone]
  );
  const selectedIncidents = useMemo(
    () => (selectedZone === "ALL" ? [] : incidents.filter((i) => i.affected_zone === selectedZone).slice(0, 3)),
    [incidents, selectedZone]
  );
  const selectedMeta = ZONE_LAYOUT.find((z) => z.zone === selectedZone);

  // Zone risk strictly mirrors OT Assets risk: highest open/investigating incident severity
  function zoneColor(sev: string | null): string {
    if (sev === "CRITICAL") return "#F9103A";
    if (sev === "HIGH") return "#F96246";
    if (sev === "MEDIUM") return "#EAB308";
    if (sev === "LOW") return "#FFEBB9";
    return "#4A5164";
  }

  function zoneRiskLabel(sev: string | null): string {
    if (sev) return sev;
    return calibrationMode ? "UNK" : "OK";
  }

  return (
    <div className="siem-card relative overflow-hidden p-5">
      <div
        className="pointer-events-none absolute -top-24 right-1/4 h-56 w-80 rounded-full opacity-15 blur-3xl"
        style={{ background: "radial-gradient(circle, #F9103A 0%, transparent 70%)" }}
      />

      <div className="relative mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h3 className="inline-flex items-center gap-1.5 text-[15px] font-medium text-[#F4F6FA]">
            OT Zone Activity
            <InfoTip text="Click any IEC 62443 Zone on the map or table to inspect its PLC/Switch/HMI assets and correlated incidents in place." />
          </h3>
          <select
            value={selectedZone}
            onChange={(e) => setSelectedZone(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#0D1017] px-3 py-1.5 text-xs text-[#D6DBE6] focus:border-[#F96246] focus:outline-none"
          >
            <option value="ALL">All IEC 62443 Zones (7)</option>
            {ZONE_LAYOUT.map((z) => (
              <option key={z.zone} value={z.zone}>
                {z.short} — {z.zone}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center rounded-lg border border-white/10 bg-[#0D1017] p-0.5 text-[11px]">
            <span className="rounded-md bg-white/10 px-2.5 py-1 font-medium uppercase text-[#F4F6FA]">
              {activeModel}
            </span>
            <span className="px-2.5 py-1 text-[#A3ABBD]">
              {calibrationMode ? `${totalScores}/${calibrationTarget} cal` : `${totalScores} windows`}
            </span>
          </div>
          <div className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-[#0D1017] px-3 py-1.5 text-[11px] text-[#E4E8F0]">
            <span
              className={`h-2 w-2 rounded-full ${
                streamPaused
                  ? "bg-[#FFEBB9]"
                  : totalScores === 0
                    ? "bg-[#EAB308]"
                    : calibrationMode
                      ? "bg-[#38BDF8]"
                      : wsConnected
                        ? "bg-[#22C55E] shadow-[0_0_8px_#22C55E]"
                        : "bg-[#8E96AA]"
              }`}
            />
            {streamPaused
              ? "Stream Paused"
              : totalScores === 0
                ? wsConnected
                  ? "Connected · No Data"
                  : "Waiting for Data"
                : calibrationMode
                  ? "Calibrating"
                  : wsConnected
                    ? "Monitoring Live"
                    : "Polling"}
          </div>
        </div>
      </div>

      <div className="relative grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-8">
          <div className="relative rounded-xl border border-white/5 bg-[#0A0C12]/80 p-3">
            <svg viewBox="0 0 700 220" className="h-52 w-full">
              <defs>
                <filter id="crimsonGlow" x="-40%" y="-40%" width="180%" height="180%">
                  <feGaussianBlur stdDeviation="4" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <pattern id="otGrid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="2" cy="2" r="0.8" fill="rgba(244,246,250,0.06)" />
              </pattern>
              <rect width="700" height="220" fill="url(#otGrid)" rx="8" />

              <text x="48" y="22" fill="#9AA3B8" fontSize="9.5" fontWeight="600" letterSpacing="1.2">
                WASTEWATER OT SEGMENT
              </text>
              <text x="494" y="22" fill="#9AA3B8" fontSize="9.5" fontWeight="600" letterSpacing="1.2">
                POTABLE WATER OT SEGMENT
              </text>

              <g stroke="rgba(244,246,250,0.12)" strokeWidth="1.4" strokeDasharray="4 4" fill="none">
                <path d="M 106 58 L 244 100" />
                <path d="M 106 142 L 244 100" />
                <path d="M 244 100 L 350 100" />
                <path d="M 350 100 L 456 100" />
                <path d="M 456 100 L 594 48" />
                <path d="M 456 100 L 594 112" />
                <path d="M 456 100 L 594 174" />
              </g>

              <g transform="translate(350, 100)">
                <polygon
                  points="0,-24 22,-11 22,11 0,24 -22,11 -22,-11"
                  fill="#151823"
                  stroke="#38BDF8"
                  strokeWidth="1.5"
                />
                <circle r="5" fill="#38BDF8" />
                <text y="38" textAnchor="middle" fill="#FFEBB9" fontSize="10" fontWeight="600">
                  SCADA CORE
                </text>
                <text y="51" textAnchor="middle" fill="#A3ABBD" fontSize="8.5">
                  OT-SIEM · DMZ
                </text>
              </g>

              {ZONE_LAYOUT.map((z) => {
                const st = statsByZone[z.zone] ?? {
                  assets: 4,
                  alerts: 0,
                  openIncidents: 0,
                  highestSeverity: null,
                  peak: 0,
                  up: 4,
                };
                const col = zoneColor(st.highestSeverity);
                const isSelected = selectedZone === z.zone;
                const dimmed = selectedZone !== "ALL" && !isSelected;

                return (
                  <g
                    key={z.zone}
                    transform={`translate(${z.x}, ${z.y})`}
                    opacity={dimmed ? 0.35 : 1}
                    className="cursor-pointer"
                    onClick={() => setSelectedZone(isSelected ? "ALL" : z.zone)}
                  >
                    {st.highestSeverity && (
                      <circle r="22" fill={col} fillOpacity="0.14" filter="url(#crimsonGlow)" />
                    )}
                    <rect
                      x="-56"
                      y="-19"
                      width="112"
                      height="38"
                      rx="8"
                      fill="#131620"
                      stroke={isSelected ? "#38BDF8" : st.highestSeverity ? col : "rgba(244,246,250,0.14)"}
                      strokeWidth={isSelected || st.highestSeverity ? "1.5" : "1"}
                    />
                    <circle cx="-44" cy="-5" r="3.5" fill={col} />
                    <text x="-35" y="-1" fill="#F4F6FA" fontSize="9.5" fontWeight="600">
                      {z.short}
                    </text>
                    <text x="-35" y="12" fill="#A8B0C2" fontSize="8">
                      {st.assets || 4} assets · {formatHits(st.alerts)}
                    </text>
                  </g>
                );
              })}
            </svg>

            <div className="mt-2 px-1">
              <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#A3ABBD]">
                <span>Zone anomaly intensity</span>
                <span className="font-mono text-[#FFEBB9]">
                  {formatHits(totalAlerts, "correlated hit")}
                </span>
              </div>
              <div className="grid grid-cols-10 gap-1">
                {HEAT_SEGMENTS.map((hex) => (
                  <div key={hex} className="h-1 rounded-full" style={{ backgroundColor: hex }} />
                ))}
              </div>
              <div className="mt-1 flex justify-between text-[10px] text-[#9AA2B5]">
                <span>Highest risk</span>
                <span>Baseline normal</span>
              </div>
            </div>
          </div>
        </div>

        {/* Right Panel: All 7 Zones Ranking OR In-Place Zone Drill-Down */}
        <div className="flex flex-col justify-between lg:col-span-4">
          {selectedZone === "ALL" ? (
            <>
              <div>
                <div className="mb-2 grid grid-cols-12 border-b border-white/8 pb-2 text-[11px] font-medium text-[#9AA2B5]">
                  <span className="col-span-5">IEC 62443 Zone</span>
                  <span className="col-span-3 inline-flex items-center gap-1">
                    Risk
                    <InfoTip text="Zone risk matches the highest open/investigating incident severity among its assets (consistent with OT Assets). Shows UNK while calibrating with zero open incidents." />
                  </span>
                  <span className="col-span-2 text-right">Open</span>
                  <span className="col-span-2 text-right">Share</span>
                </div>
                <div className="space-y-1.5">
                  {rankedZones.map((z) => {
                    const share = totalAlerts > 0 ? Math.round((z.alerts / totalAlerts) * 100) : 0;
                    const dotColor = zoneColor(z.highestSeverity);
                    const riskLbl = zoneRiskLabel(z.highestSeverity);
                    return (
                      <button
                        key={z.zone}
                        onClick={() => setSelectedZone(z.zone)}
                        className="grid w-full grid-cols-12 items-center rounded-lg px-2 py-1 text-left text-xs transition hover:bg-white/5"
                      >
                        <span className="col-span-5 flex items-center gap-2 truncate text-[#E4E8F0]">
                          <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: dotColor }} />
                          <span className="truncate">{z.short}</span>
                        </span>
                        <span
                          className="col-span-3 font-mono text-[10px] font-semibold uppercase"
                          style={{ color: z.highestSeverity ? dotColor : "#9AA2B5" }}
                        >
                          {riskLbl}
                        </span>
                        <span className="col-span-2 text-right font-mono text-[#E4E8F0]">{z.openIncidents}</span>
                        <span className="col-span-2 text-right font-mono text-[#A3ABBD]">{share}%</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="mt-3 flex items-center justify-between rounded-lg border border-white/6 bg-[#0C0E14] px-3 py-2 text-[11px] text-[#7D8496]">
                <span>{devices.length || 28} OT Assets Monitored</span>
                <span className="font-mono text-[#FFEBB9]">SL-2 / SL-3</span>
              </div>
            </>
          ) : (
            <div className="flex h-full flex-col justify-between space-y-3">
              <div>
                <div className="mb-2 flex items-center justify-between border-b border-white/8 pb-2">
                  <button
                    onClick={() => setSelectedZone("ALL")}
                    className="inline-flex items-center gap-1 text-xs text-[#8E95A5] hover:text-[#F4F6FA]"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    All zones
                  </button>
                  <span className="font-mono text-[11px] text-[#FFEBB9]">{selectedMeta?.sl ?? "SL-2"}</span>
                </div>

                <div className="text-sm font-semibold text-[#F4F6FA]">{selectedMeta?.short}</div>
                <div className="text-[11px] text-[#7D8496]">{selectedZone}</div>

                <div className="mt-3 space-y-1.5">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-[#6E7587]">
                    Zone Assets ({selectedDevices.length})
                  </div>
                  {selectedDevices.map((d) => (
                    <div
                      key={d.id}
                      className="flex items-center justify-between rounded-lg border border-white/6 bg-[#0D1017] px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate text-[#E4E8F0]">{d.name}</span>
                      <span className="ml-2 shrink-0 font-mono text-[11px] text-[#FFEBB9]">{d.ip_address}</span>
                    </div>
                  ))}
                </div>

                {selectedIncidents.length > 0 && (
                  <div className="mt-3 space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-[#6E7587]">
                      Latest Zone Incidents
                    </div>
                    {selectedIncidents.map((inc) => (
                      <button
                        key={inc.id}
                        onClick={() => onInspectIncident?.(inc.id)}
                        className="flex w-full items-center justify-between rounded-md bg-[#F9103A]/10 px-2 py-1 text-left text-[11px] text-[#F4F6FA] hover:bg-[#F9103A]/20"
                      >
                        <span className="truncate">
                          #{inc.id} {inc.attack_type}
                        </span>
                        <span className="ml-2 shrink-0 font-mono text-[#F96246]">{inc.mitre_id}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <button
                onClick={() => onOpenZoneAssets?.(selectedZone)}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-xs font-medium text-[#F4F6FA] transition hover:border-[#F96246]/50 hover:bg-white/10"
              >
                Filter in OT Assets
                <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
