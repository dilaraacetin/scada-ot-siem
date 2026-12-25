import { ArrowUpRight, Pause, Play } from "lucide-react";
import { useMemo } from "react";

import type { AnomalyStatus, DeviceRecord, IncidentRecord, ScorePoint } from "../api/types";
import { InfoTip } from "../components/InfoTip";
import { KpiStrip, PageHeader } from "../components/layout/PageHeader";
import { ScoreChart } from "../components/ScoreChart";
import { ZoneTopologyMap } from "../components/ZoneTopologyMap";
import {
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

  const { topActions, priorityTotals, totalOpen } = useMemo(() => {
    const openOnly = incidents.filter((i) => i.status === "OPEN" || i.status === "INVESTIGATING");
    const counts: Record<ActionPriority, number> = { NOW: 0, NEXT: 0, MONITOR: 0 };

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
        byAsset.set(key, { lead: inc, priority: prio, assetAlerts: 1, totalHits: inc.hit_count });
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
      return (parseUtcIso(b.lead.last_seen)?.getTime() ?? 0) - (parseUtcIso(a.lead.last_seen)?.getTime() ?? 0);
    });

    return {
      topActions: sorted.slice(0, 5),
      priorityTotals: counts,
      totalOpen: openOnly.length,
    };
  }, [incidents, deviceById]);

  const onlineCount = useMemo(() => devices.filter((d) => d.is_reachable).length, [devices]);
  const unpatchedCount = useMemo(
    () => devices.filter((d) => (d.advisories?.length ?? 0) > 0).length,
    [devices]
  );
  const lastDataText = formatRelativeTime(status?.last_score_at ?? latest?.data_timestamp ?? null);
  const activeModelUpper = (status?.active_model ?? "ensemble").toUpperCase();
  const calPct = Math.min(100, Math.round((totalScores / Math.max(calTarget, 1)) * 100));

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Overview"
        subtitle="Real-time hybrid OT/ICS anomaly detection across 7 IEC 62443 water infrastructure zones"
        rightSlot={
          <span className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-[#111114] px-3 py-1.5 font-mono text-[11px] text-[#A1A1AA]">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                streamPaused ? "bg-[#EAB308]" : wsConnected ? "bg-[#22C55E]" : "bg-[#A1A1AA]"
              }`}
            />
            Last telemetry: <span className="text-[#FAFAFA]">{lastDataText}</span>
          </span>
        }
      />

      {/* Unified 4-Metric Hairline KPI Strip */}
      <KpiStrip
        items={[
          {
            label: "Open & Investigating",
            value: totalOpen,
            accent: totalOpen > 0 ? "coral" : "default",
            caption: `${priorityTotals.NOW} NOW · ${priorityTotals.NEXT} NEXT · ${priorityTotals.MONITOR} MONITOR`,
          },
          {
            label: "NOW Priority Alerts",
            value: priorityTotals.NOW,
            accent: priorityTotals.NOW > 0 ? "crimson" : "default",
            caption:
              priorityTotals.NOW > 0
                ? "Immediate OT operator triage required"
                : "No critical escalations active",
          },
          {
            label: "OT Assets Online",
            value: `${onlineCount}/${devices.length}`,
            accent: onlineCount < devices.length ? "crimson" : "default",
            caption: `${unpatchedCount} assets with unpatched firmware CVEs`,
          },
          {
            label: "Detection Engine",
            value: activeModelUpper,
            accent: "default",
            badge: isCalibrating ? `${calPct}%` : "2-of-3",
            caption: isCalibrating
              ? `Baseline learning (${totalScores}/${calTarget} windows)`
              : status?.threshold
                ? `Calibrated threshold ${status.threshold.toFixed(4)}`
                : "Hybrid Rule + ML active",
          },
        ]}
      />

      {/* Row 2: Live Anomaly Score Stream (Left 7) + Priority Triage Feed (Right 5) */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="siem-card flex flex-col justify-between p-5 xl:col-span-7">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="inline-flex items-center gap-1.5 text-[14px] font-semibold text-[#FAFAFA]">
                Anomaly Score Stream
                <InfoTip text="Real-time model deviation score per 1-minute window. Click any red alert dot to inspect its correlated Incident." />
              </h2>
              <p className="mt-0.5 font-mono text-[11px] text-[#71717A]">
                Latest{" "}
                <span className="text-[#FAFAFA]">{latest ? latest.score.toFixed(4) : "—"}</span>
                {" · "}Threshold{" "}
                <span className="text-[#D4D4D8]">
                  {status?.threshold ? status.threshold.toFixed(4) : "Pending calibration"}
                </span>
              </p>
            </div>
            <button
              onClick={onTogglePause}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                streamPaused
                  ? "border-white/30 bg-white/10 text-[#FAFAFA]"
                  : "border-white/[0.09] bg-[#09090B] text-[#A1A1AA] hover:border-white/20 hover:text-[#FAFAFA]"
              }`}
            >
              {streamPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
              {streamPaused ? "Resume" : "Pause"}
            </button>
          </div>
          <ScoreChart
            scores={scores}
            threshold={status?.threshold ?? null}
            onAlertClick={onInspectIncident}
          />
        </div>

        {/* Clean Hairline Priority Feed (inspired by quiet row rhythm) */}
        <div className="siem-card flex flex-col justify-between p-5 xl:col-span-5">
          <div>
            <div className="mb-3 flex items-center justify-between gap-2">
              <div>
                <h2 className="inline-flex items-center gap-1.5 text-[14px] font-semibold text-[#FAFAFA]">
                  Priority Triage — Start Here
                  <InfoTip text="Top OT assets prioritized by Severity, Controller Criticality, and unpatched Critical CVEs." />
                </h2>
                <p className="mt-0.5 text-[11px] text-[#7D869B]">
                  Deduplicated by OT asset · highest urgency first
                </p>
              </div>
              <button
                onClick={onOpenIncidents}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#D4D4D8] transition hover:text-[#FAFAFA]"
              >
                View all ({totalOpen})
                <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {topActions.length === 0 ? (
              <div className="flex h-52 items-center justify-center rounded-lg border border-white/[0.05] bg-[#09090B] text-xs text-[#71717A]">
                No open incidents requiring triage.
              </div>
            ) : (
              <div className="divide-y divide-white/[0.06] border-t border-white/[0.06]">
                {topActions.map(({ lead, priority, assetAlerts, totalHits }) => (
                  <button
                    key={lead.id}
                    onClick={() => onInspectIncident(lead.id)}
                    className="group flex w-full items-center justify-between gap-3 rounded-md px-1.5 py-3 text-left transition hover:bg-white/[0.03]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span
                          className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wide ${actionPriorityBadgeClass(priority)}`}
                        >
                          {priority}
                        </span>
                        <span className="truncate text-[13px] font-medium text-[#FAFAFA] group-hover:underline">
                          {lead.affected_device_name || "Unknown Asset"}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 truncate text-[11px] text-[#71717A]">
                        <span className="truncate text-[#D4D4D8]">{lead.attack_type}</span>
                        <span>·</span>
                        <span className="shrink-0">{formatZoneShort(lead.affected_zone)}</span>
                      </div>
                    </div>

                    <div className="shrink-0 text-right font-mono text-[11px]">
                      <div
                        className={
                          isFutureTimestamp(lead.last_seen) ? "text-[#EAB308]" : "text-[#939CB0]"
                        }
                      >
                        {isFutureTimestamp(lead.last_seen)
                          ? "Clock err"
                          : formatRelativeTime(lead.last_seen)}
                      </div>
                      <div className="mt-0.5 text-[10px] text-[#667085]">
                        {assetAlerts} alert{assetAlerts === 1 ? "" : "s"} · {formatHits(totalHits)}
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Row 3: Full-Width Interactive IEC 62443 Zone Topology */}
      <ZoneTopologyMap
        devices={devices}
        incidents={incidents}
        calibrationMode={isCalibrating}
        onOpenZoneAssets={onOpenZoneAssets}
        onInspectIncident={onInspectIncident}
      />
    </div>
  );
}
