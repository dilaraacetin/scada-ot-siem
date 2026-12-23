import { AlertTriangle, ArrowUpRight, CheckCircle2, Clock, Pause, Play } from "lucide-react";
import { useMemo } from "react";

import type { AnomalyStatus, DeviceRecord, IncidentRecord, ScorePoint } from "../api/types";
import { InfoTip } from "../components/InfoTip";
import { ScoreChart } from "../components/ScoreChart";
import { ZoneTopologyMap } from "../components/ZoneTopologyMap";
import {
  formatDateTimeCompact,
  formatHits,
  formatRelativeTime,
  isFutureTimestamp,
  parseUtcIso,
} from "../utils/format";
import {
  type ActionPriority,
  actionPriorityBadgeClass,
  computeActionPriority,
  formatZoneShort,
} from "../utils/otGlossary";

interface Props {
  status: AnomalyStatus | null;
  scores: ScorePoint[];
  incidents: IncidentRecord[];
  devices: DeviceRecord[];
  wsConnected: boolean;
  streamPaused: boolean;
  onTogglePause: () => void;
  onInspectIncident: (id: number) => void;
  onOpenIncidents: () => void;
  onOpenZoneAssets: (zone: string) => void;
}

const PRIORITY_RANK: Record<ActionPriority, number> = { NOW: 3, NEXT: 2, MONITOR: 1 };
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

export function OverviewPage({
  status,
  scores,
  incidents,
  devices,
  wsConnected,
  streamPaused,
  onTogglePause,
  onInspectIncident,
  onOpenIncidents,
  onOpenZoneAssets,
}: Props) {
  const latest = scores[scores.length - 1];
  const isCalibrating = Boolean(status?.calibration_mode);
  const calTarget = status?.auto_calibration_target ?? 180;
  const totalScores = status?.total_scores ?? 0;

  const deviceById = useMemo(() => {
    const map = new Map<number, DeviceRecord>();
    for (const d of devices) map.set(d.id, d);
    return map;
  }, [devices]);

  // Aggregate open incidents by asset into Top 3 Priority Actions (Dragos Now / Next / Monitor model)
  const { topActions, priorityTotals, totalOpen } = useMemo(() => {
    const openOnly = incidents.filter((i) => i.status === "OPEN" || i.status === "INVESTIGATING");
    const counts: Record<ActionPriority, number> = { NOW: 0, NEXT: 0, MONITOR: 0 };

    // Deduplicate by asset so one noisy PLC doesn't fill all 3 priority slots
    const byAsset = new Map<
      string,
      {
        lead: IncidentRecord;
        priority: ActionPriority;
        assetAlerts: number;
        totalHits: number;
      }
    >();

    for (const inc of openOnly) {
      const dev = inc.affected_device_id ? deviceById.get(inc.affected_device_id) : undefined;
      const prio = computeActionPriority(
        inc.severity,
        dev?.criticality ?? "medium",
        dev?.critical_cve_count ?? 0
      );
      counts[prio] += 1;

      const key =
        inc.affected_device_id !== null
          ? `dev:${inc.affected_device_id}`
          : `name:${inc.affected_device_name || inc.id}`;
      const existing = byAsset.get(key);
      if (!existing) {
        byAsset.set(key, {
          lead: inc,
          priority: prio,
          assetAlerts: 1,
          totalHits: inc.hit_count,
        });
      } else {
        existing.assetAlerts += 1;
        existing.totalHits += inc.hit_count;
        const betterPrio = PRIORITY_RANK[prio] > PRIORITY_RANK[existing.priority];
        const samePrioBetterSev =
          PRIORITY_RANK[prio] === PRIORITY_RANK[existing.priority] &&
          (SEV_RANK[inc.severity] ?? 0) > (SEV_RANK[existing.lead.severity] ?? 0);
        if (betterPrio || samePrioBetterSev) {
          existing.lead = inc;
          existing.priority = prio;
        }
      }
    }

    const sorted = Array.from(byAsset.values()).sort((a, b) => {
      const pd = PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority];
      if (pd !== 0) return pd;
      const sd = (SEV_RANK[b.lead.severity] ?? 0) - (SEV_RANK[a.lead.severity] ?? 0);
      if (sd !== 0) return sd;
      const ta = parseUtcIso(a.lead.last_seen)?.getTime() ?? 0;
      const tb = parseUtcIso(b.lead.last_seen)?.getTime() ?? 0;
      return tb - ta;
    });

    return {
      topActions: sorted.slice(0, 3),
      priorityTotals: counts,
      totalOpen: openOnly.length,
    };
  }, [incidents, deviceById]);

  const lastDataText = formatRelativeTime(status?.last_score_at ?? latest?.data_timestamp ?? null);
  const activeModelUpper = (status?.active_model ?? "gdn").toUpperCase();
  const calPct = Math.min(100, Math.round((totalScores / Math.max(calTarget, 1)) * 100));

  return (
    <div className="space-y-4">
      {/* Single Unified System Status Bar (eliminates calibration/posture repetition across the page) */}
      <div
        className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-2.5 text-xs ${
          totalScores === 0
            ? "border-[#EAB308]/40 bg-[#EAB308]/10 text-[#FFEBB9]"
            : isCalibrating
              ? "border-[#38BDF8]/35 bg-[#38BDF8]/10 text-[#E0F2FE]"
              : "border-[#22C55E]/30 bg-[#22C55E]/8 text-[#D8F5E3]"
        }`}
      >
        <div className="flex flex-wrap items-center gap-2">
          {totalScores === 0 ? (
            <AlertTriangle className="h-4 w-4 shrink-0 text-[#EAB308]" />
          ) : isCalibrating ? (
            <Clock className="h-4 w-4 shrink-0 text-[#38BDF8]" />
          ) : (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[#22C55E]" />
          )}
          <span className="font-semibold">
            {totalScores === 0
              ? wsConnected
                ? `Connected, waiting for telemetry (${activeModelUpper} · 0/${calTarget})`
                : `Waiting for telemetry (${activeModelUpper} · 0/${calTarget})`
              : isCalibrating
                ? `Calibrating ${activeModelUpper} (${totalScores}/${calTarget} windows · ${calPct}%)`
                : `Monitoring Active · ${activeModelUpper}`}
          </span>
          <span className="text-[#C5CBD8]">
            {totalScores === 0
              ? "· Stream connected; live alerting starts after baseline calibration."
              : isCalibrating
                ? "· Live alerting paused during baseline learning."
                : status?.threshold
                  ? `· Threshold ${status.threshold.toFixed(4)} · ${devices.length} assets monitored`
                  : `· ${devices.length} assets monitored`}
          </span>
        </div>
        <span className="font-mono text-[11px] text-[#C5CBD8]">
          {streamPaused ? "Stream paused" : wsConnected ? "Live" : "Polling"} · Last telemetry:{" "}
          <span className="text-[#F4F6FA]">{lastDataText}</span>
        </span>
      </div>

      {/* Interactive IEC 62443 Zone Topology */}
      <ZoneTopologyMap
        devices={devices}
        incidents={incidents}
        calibrationMode={isCalibrating}
        onOpenZoneAssets={onOpenZoneAssets}
        onInspectIncident={onInspectIncident}
      />

      {/* Row 2: Live Anomaly Score Stream + Decision-First Priority Triage (Top 3) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="siem-card flex flex-col justify-between p-5 xl:col-span-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="inline-flex items-center gap-1.5 text-[15px] font-medium text-[#F4F6FA]">
                Anomaly Score Stream
                <InfoTip text="Real-time model deviation score per 1-minute window. Click any red alert dot to inspect its correlated Incident." />
              </h3>
              <p className="mt-0.5 text-xs text-[#A3ABBD]">
                Latest:{" "}
                <span className="font-mono text-[#F4F6FA]">{latest ? latest.score.toFixed(4) : "—"}</span>
                {" · "}Threshold:{" "}
                <span className="font-mono text-[#FFEBB9]">
                  {status?.threshold ? status.threshold.toFixed(4) : "Pending calibration"}
                </span>
              </p>
            </div>
            <button
              onClick={onTogglePause}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                streamPaused
                  ? "border-[#38BDF8]/50 bg-[#38BDF8]/15 text-[#E0F2FE]"
                  : "border-white/10 bg-[#0D1017] text-[#D6DBE6] hover:border-[#38BDF8]/50"
              }`}
              title={streamPaused ? "Resume live chart updates" : "Pause chart to inspect spikes"}
            >
              {streamPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
              {streamPaused ? "Resume" : "Pause"}
            </button>
          </div>
          <ScoreChart scores={scores} threshold={status?.threshold ?? null} onAlertClick={onInspectIncident} />
        </div>

        {/* Priority Triage: Top 3 Actions (Start Here) */}
        <div className="siem-card flex flex-col justify-between p-5 xl:col-span-5">
          <div>
            <div className="mb-3 flex items-start justify-between gap-2">
              <div>
                <h3 className="inline-flex items-center gap-1.5 text-[15px] font-medium text-[#F4F6FA]">
                  Priority Triage — Start Here
                  <InfoTip text="Top 3 OT assets requiring analyst attention, prioritized using Severity + Asset Criticality (NOW = immediate action, NEXT = shift triage, MONITOR = observe)." />
                </h3>
                <p className="mt-0.5 text-xs text-[#A3ABBD]">
                  <span className="font-mono text-[#FFD6DE]">{priorityTotals.NOW} NOW</span>
                  {" · "}
                  <span className="font-mono text-[#FEF08A]">{priorityTotals.NEXT} NEXT</span>
                  {" · "}
                  <span className="font-mono text-[#C5CBD8]">{priorityTotals.MONITOR} MONITOR</span>
                </p>
              </div>
              <button
                onClick={onOpenIncidents}
                className="inline-flex items-center gap-1 rounded-lg border border-white/10 px-2.5 py-1 text-xs text-[#D6DBE6] transition hover:border-[#38BDF8]/50 hover:text-[#F4F6FA]"
              >
                Queue ({totalOpen})
                <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {topActions.length === 0 ? (
              <div className="flex h-44 items-center justify-center rounded-xl border border-white/6 bg-[#0B0D14] text-xs text-[#A3ABBD]">
                No open incidents requiring triage.
              </div>
            ) : (
              <div className="space-y-2.5">
                {topActions.map(({ lead, priority, assetAlerts, totalHits }) => (
                  <button
                    key={lead.id}
                    onClick={() => onInspectIncident(lead.id)}
                    className="w-full rounded-xl border border-white/8 bg-[#0C0E15] p-3.5 text-left transition hover:border-[#38BDF8]/55 hover:bg-[#11141E]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold tracking-wide ${actionPriorityBadgeClass(priority)}`}
                        >
                          {priority}
                        </span>
                        <span className="text-xs font-medium text-[#F4F6FA]">
                          {lead.affected_device_name || "Unknown Asset"}
                        </span>
                      </div>
                      <span
                        className={`font-mono text-[10px] ${
                          isFutureTimestamp(lead.last_seen) ? "text-[#EAB308]" : "text-[#9AA2B5]"
                        }`}
                      >
                        {isFutureTimestamp(lead.last_seen)
                          ? "Clock error"
                          : formatDateTimeCompact(lead.last_seen)}
                      </span>
                    </div>
                    <div className="mt-1.5 flex items-baseline justify-between gap-2">
                      <span className="truncate text-xs text-[#D6DBE6]">{lead.attack_type}</span>
                      <span className="shrink-0 font-mono text-[10px] text-[#A3ABBD]">
                        {formatZoneShort(lead.affected_zone)} · {assetAlerts} alert{assetAlerts === 1 ? "" : "s"} ·{" "}
                        {formatHits(totalHits)}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            onClick={onOpenIncidents}
            className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-xs font-medium text-[#F4F6FA] transition hover:border-[#38BDF8]/55 hover:bg-white/10"
          >
            Open Full Triage Queue
            <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
