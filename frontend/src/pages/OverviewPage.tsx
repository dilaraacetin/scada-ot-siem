import { AlertTriangle, ArrowUpRight, CheckCircle2, Clock, Pause, Play } from "lucide-react";

import type { AnomalyStatus, DeviceRecord, IncidentRecord, ScorePoint } from "../api/types";
import { ArcGauge } from "../components/ArcGauge";
import { InfoTip } from "../components/InfoTip";
import { ScoreChart } from "../components/ScoreChart";
import { ZoneTopologyMap } from "../components/ZoneTopologyMap";
import { formatHits, formatRelativeTime } from "../utils/format";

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

const SHORT_TACTIC: Record<string, string> = {
  "Impair Process Control": "Impair Control",
  "Inhibit Response Function": "Inhibit Response",
  "Lateral Movement": "Lateral Move",
};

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
  const calPct = status ? Math.min(100, Math.round((totalScores / Math.max(calTarget, 1)) * 100)) : 0;

  // Never show a misleading numeric risk score while calibrating or before threshold/data exist
  const riskPct: number | null =
    !isCalibrating && latest && status?.threshold && status.threshold > 0
      ? Math.min(100, Math.round((latest.score / status.threshold) * 65))
      : null;

  const openCount = incidents.filter((i) => i.status === "OPEN").length;
  const investigatingCount = incidents.filter((i) => i.status === "INVESTIGATING").length;
  const triagedCount = incidents.filter((i) => i.status !== "OPEN").length;
  const triagePct = isCalibrating
    ? calPct
    : incidents.length > 0
      ? Math.round((triagedCount / incidents.length) * 100)
      : 100;

  const tacticCounts = new Map<string, number>();
  let totalCorrelatedHits = 0;
  for (const inc of incidents) {
    const raw = inc.mitre_tactic && inc.mitre_tactic !== "N/A" ? inc.mitre_tactic : "Unclassified";
    const key = SHORT_TACTIC[raw] ?? raw;
    tacticCounts.set(key, (tacticCounts.get(key) ?? 0) + inc.hit_count);
    totalCorrelatedHits += inc.hit_count;
  }
  const topTactics = Array.from(tacticCounts.entries())
    .sort((a, b) => a[1] - b[1])
    .slice(-3);

  const displayTactics: [string, number][] =
    topTactics.length > 0
      ? topTactics
      : [
          ["Discovery", 0],
          ["Initial Access", 0],
          ["Impair Control", 0],
        ];
  const maxTacticVal = Math.max(...displayTactics.map(([, c]) => c), 1);

  const lastDataText = formatRelativeTime(status?.last_score_at ?? latest?.data_timestamp ?? null);
  const activeModelUpper = (status?.active_model ?? "gdn").toUpperCase();

  return (
    <div className="space-y-4">
      {/* Unified Detection Posture Strip (distinguishes Connected-No-Data vs Calibrating vs Monitoring) */}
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
                ? `Connected, no telemetry data yet (${activeModelUpper} · 0/${calTarget})`
                : `Waiting for ${activeModelUpper} telemetry windows (0/${calTarget})`
              : isCalibrating
                ? `Calibrating ${activeModelUpper} (${totalScores}/${calTarget} windows)`
                : `Active Detection (${activeModelUpper})`}
          </span>
          <span className="text-[#C5CBD8]">
            {totalScores === 0
              ? "· Stream socket is open, waiting for first scored window. Alerting is inactive."
              : isCalibrating
                ? "· Live anomaly alerting is paused until baseline calibration completes (historical incidents remain below)."
                : streamPaused
                  ? "· Chart updates paused for inspection (backend monitoring remains active)."
                  : status?.threshold
                    ? `· Threshold ${status.threshold.toFixed(4)} · ${openCount} open incident${openCount === 1 ? "" : "s"}.`
                    : "· Baseline threshold pending."}
          </span>
        </div>
        <span className="font-mono text-[11px] text-[#C5CBD8]">
          Last telemetry: <span className="text-[#F4F6FA]">{lastDataText}</span>
        </span>
      </div>

      <ZoneTopologyMap
        devices={devices}
        incidents={incidents}
        activeModel={status?.active_model ?? "gdn"}
        totalScores={totalScores}
        calibrationMode={isCalibrating}
        calibrationTarget={calTarget}
        wsConnected={wsConnected}
        streamPaused={streamPaused}
        onOpenZoneAssets={onOpenZoneAssets}
        onInspectIncident={onInspectIncident}
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="siem-card flex flex-col justify-between p-5 xl:col-span-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="inline-flex items-center gap-1.5 text-[15px] font-medium text-[#F4F6FA]">
                Anomaly Score Stream
                <InfoTip text="Real-time model deviation score per 1-minute window. Red markers are K-of-N confirmed alerts — click any red dot to inspect its correlated Incident." />
              </h3>
              <p className="mt-0.5 text-xs text-[#A3ABBD]">
                Latest:{" "}
                <span className="font-mono text-[#F4F6FA]">{latest ? latest.score.toFixed(4) : "—"}</span>
                {" · "}Threshold:{" "}
                <span className="font-mono text-[#FFEBB9]">
                  {status?.threshold ? status.threshold.toFixed(4) : "Calibrating"}
                </span>
                {" · "}Posture:{" "}
                <span className={isCalibrating ? "text-[#FFEBB9]" : "text-[#22C55E]"}>
                  {isCalibrating ? "CALIBRATING" : "MONITORING"}
                </span>
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                onClick={onTogglePause}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  streamPaused
                    ? "border-[#FFEBB9]/40 bg-[#FFEBB9]/10 text-[#FFEBB9]"
                    : "border-white/10 bg-[#0D1017] text-[#D6DBE6] hover:border-[#F96246]/50"
                }`}
                title={streamPaused ? "Resume live chart updates" : "Pause chart to inspect spikes"}
              >
                {streamPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                {streamPaused ? "Resume" : "Pause"}
              </button>
              <button
                onClick={onOpenIncidents}
                className="rounded-lg border border-white/10 p-1.5 text-[#A3ABBD] transition hover:border-[#F96246]/50 hover:text-[#F4F6FA]"
                title="Open Incidents"
              >
                <ArrowUpRight className="h-4 w-4" />
              </button>
            </div>
          </div>
          <ScoreChart scores={scores} threshold={status?.threshold ?? null} onAlertClick={onInspectIncident} />
        </div>

        <div className="flex flex-col gap-4 xl:col-span-5">
          <div className="grid grid-cols-2 gap-4">
            <ArcGauge
              title={isCalibrating ? "Calibration" : "Triage Progress"}
              value={triagePct}
              subtitle={
                isCalibrating
                  ? `${totalScores}/${calTarget} windows`
                  : `${openCount} open · ${investigatingCount} active`
              }
              tooltip={
                isCalibrating
                  ? "Clean baseline windows collected before monitoring starts automatically."
                  : "Percentage of recent incidents triaged (Investigating, Resolved, or False Positive)."
              }
              variant="crimson"
              onClick={onOpenIncidents}
            />
            <ArcGauge
              title="OT Risk Index"
              value={riskPct}
              subtitle={
                riskPct !== null && latest && status?.threshold
                  ? `${(latest.score / status.threshold).toFixed(2)}× threshold`
                  : isCalibrating
                    ? "Unavailable while calibrating"
                    : "Waiting for telemetry"
              }
              tooltip="Live ratio of the current anomaly score against the calibrated threshold (65% = at threshold, 100% = severe breach). Shown as — while calibrating."
              variant={riskPct !== null && riskPct >= 65 ? "crimson" : "neutral"}
              onClick={onOpenIncidents}
            />
          </div>

          <div
            onClick={onOpenIncidents}
            className="siem-card flex flex-1 cursor-pointer flex-col justify-between p-4 transition hover:border-[#F9103A]/35"
          >
            <div className="flex items-start justify-between">
              <div>
                <h3 className="inline-flex items-center gap-1.5 text-[14px] font-medium text-[#F4F6FA]">
                  Threats by MITRE Tactic
                  <InfoTip text="Bars count total correlated alert hits across all incidents (a single incident can contain multiple consecutive hits). Subtitle shows incident counts vs total correlated hits." />
                </h3>
                <p className="mt-0.5 text-xs text-[#A3ABBD]">
                  {formatHits(totalCorrelatedHits, "correlated hit")} across {incidents.length} incidents ({openCount} open)
                </p>
              </div>
              <ArrowUpRight className="h-4 w-4 text-[#9AA2B5]" />
            </div>

            <div className="mt-4 grid grid-cols-3 items-end gap-2.5">
              {displayTactics.map(([tactic, count], idx) => {
                const isPeak = idx === displayTactics.length - 1 && count > 0;
                const heightPx = Math.max(36, Math.round((count / maxTacticVal) * 96));
                const topBarColor = isPeak ? "#F9103A" : idx === 1 ? "#9AA2B5" : "#6B7388";
                const bgGradient = isPeak
                  ? "linear-gradient(180deg, rgba(249,16,58,0.62) 0%, rgba(249,16,58,0.10) 100%)"
                  : idx === 1
                    ? "linear-gradient(180deg, rgba(154,162,181,0.24) 0%, rgba(154,162,181,0.04) 100%)"
                    : "linear-gradient(180deg, rgba(107,115,136,0.24) 0%, rgba(107,115,136,0.03) 100%)";

                return (
                  <div key={tactic} className="flex flex-col justify-end">
                    <div className="mb-1.5 flex items-center justify-between gap-1 text-[11px]">
                      <span className="truncate text-[#E4E8F0]">{tactic}</span>
                      <span className="font-mono text-[10px] text-[#A3ABBD]">{count}</span>
                    </div>
                    <div
                      className="w-full rounded-t-sm transition-all"
                      style={{
                        height: `${heightPx}px`,
                        borderTop: `2.5px solid ${topBarColor}`,
                        background: bgGradient,
                      }}
                    />
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
