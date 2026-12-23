import { Activity, AlertCircle, Layers, Network } from "lucide-react";

import type { XaiFeature, XaiPayload } from "../api/types";
import {
  formatBaselineMultiple,
  formatZoneShort,
  getFeatureMeta,
} from "../utils/otGlossary";

interface Props {
  xai: XaiPayload;
  peakScore?: number;
  threshold?: number | null;
  incidentAttackType?: string;
  incidentModel?: string;
  activeModel?: string;
  section?: "all" | "summary" | "technical";
}

function inferFeatureHint(feature: string): string {
  const f = feature.toLowerCase();
  if (f.includes("badcomm")) return "SNMP auth/community anomaly";
  if (f.includes("setreq")) return "SNMP/Modbus write or config anomaly";
  if (f.includes("ping_ports")) return "Network port scan";
  if (f.includes("syslog")) return "Syslog event burst";
  if (f.includes("ping_loss")) return "Connectivity / packet loss";
  if (f.includes("snmp_inpkts") || f.includes("snmp_getnexts")) return "SNMP traffic / polling spike";
  return "";
}

function titlesAlign(attackType: string | undefined, primaryFeature: string): boolean {
  if (!attackType) return true;
  const a = attackType.toLowerCase();
  const f = primaryFeature.toLowerCase();
  if (f.includes("badcomm")) return a.includes("unauthorized") || a.includes("plc") || a.includes("snmp");
  if (f.includes("setreq")) return a.includes("modbus") || a.includes("config") || a.includes("write");
  if (f.includes("ping_ports")) return a.includes("scan") || a.includes("polling");
  if (f.includes("syslog")) return a.includes("syslog") || a.includes("login") || a.includes("restart") || a.includes("config");
  if (f.includes("ping_loss")) return a.includes("interface") || a.includes("availability") || a.includes("restart");
  if (f.includes("snmp_inpkts") || f.includes("snmp_getnexts")) return a.includes("snmp") || a.includes("polling");
  return true;
}

function fmtVal(n: number): string {
  if (Math.abs(n) >= 100) return Math.round(n).toLocaleString();
  if (Math.abs(n) >= 10) return n.toFixed(1);
  return n.toFixed(2);
}

function buildPlainHeadline(primary: XaiFeature): string {
  const meta = getFeatureMeta(primary.feature);
  const mult = formatBaselineMultiple(primary.observed, primary.expected);
  const unitSuffix = meta.unit ? ` ${meta.unit}` : "";

  if (mult.direction === "new") {
    return `${meta.label} on ${primary.device_name} jumped from ${fmtVal(primary.expected)} to ${fmtVal(primary.observed)}${unitSuffix}.`;
  }
  if (mult.direction === "above") {
    return `${meta.label} on ${primary.device_name} is ~${mult.display} baseline (${fmtVal(primary.observed)} vs ${fmtVal(primary.expected)}${unitSuffix}).`;
  }
  return `${meta.label} on ${primary.device_name} dropped to ${mult.display} of baseline (${fmtVal(primary.observed)} vs ${fmtVal(primary.expected)}${unitSuffix}).`;
}

export function XaiPanel({
  xai,
  peakScore,
  threshold,
  incidentAttackType,
  incidentModel,
  activeModel,
  section = "all",
}: Props) {
  const showSummary = section === "all" || section === "summary";
  const showTechnical = section === "all" || section === "technical";
  const features = xai.top_features ?? [];
  const primary = features[0] ?? null;
  const neighbors = xai.model_context?.gdn_correlated_neighbors ?? [];
  const ensembleVotes = xai.model_context?.ensemble_votes;
  const ensembleRatios = xai.model_context?.ensemble_ratios;
  const isHistoricalModel =
    Boolean(incidentModel && activeModel && incidentModel.toLowerCase() !== activeModel.toLowerCase());
  const ruleModelMismatch = primary ? !titlesAlign(incidentAttackType, primary.feature) : false;

  const scoreRatio =
    peakScore !== undefined && threshold && threshold > 0 ? peakScore / threshold : null;

  const spreadNotice = primary
    ? primary.contribution_pct < 20
      ? {
          tone: "distributed" as const,
          text: `Distributed impact: top channel explains ${primary.contribution_pct.toFixed(1)}% of total error — anomaly is spread across multiple channels or devices.`,
        }
      : primary.contribution_pct < 45
        ? {
            tone: "multi" as const,
            text: `Multi-channel anomaly: top channel explains ${primary.contribution_pct.toFixed(1)}% of total deviation.`,
          }
        : {
            tone: "focused" as const,
            text: `Focused spike: top channel alone drives ${primary.contribution_pct.toFixed(1)}% of total deviation.`,
          }
    : null;

  const rows = features.map((f) => {
    const meta = getFeatureMeta(f.feature);
    const mult = formatBaselineMultiple(f.observed, f.expected);
    return {
      feature: f,
      meta,
      mult,
      logMag: Math.log1p(Math.max(mult.multiple, 0.2)),
    };
  });
  const maxLogMag = Math.max(...rows.map((r) => r.logMag), Math.log1p(2));

  return (
    <div className="space-y-3.5">
      {/* Plain-English Takeaway Card + Score/Threshold Ratio + Spread Notice */}
      {showSummary && (primary || xai.summary) && (
        <div className="rounded-xl border border-[#F96246]/35 bg-gradient-to-r from-[#F9103A]/10 via-[#F96246]/6 to-transparent p-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex items-start gap-2.5">
              <Activity className="mt-0.5 h-4 w-4 shrink-0 text-[#F96246]" />
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#FFEBB9]">
                  Model XAI Root Cause (Top Neural Signal)
                </div>
                <p className="mt-1 text-sm font-medium leading-snug text-[#F4F6FA]">
                  {primary ? buildPlainHeadline(primary) : xai.summary}
                </p>
              </div>
            </div>

            {peakScore !== undefined && (
              <div className="shrink-0 rounded-lg border border-white/12 bg-[#0C0E15]/90 px-3 py-1.5 text-right font-mono">
                <div className="text-[11px] text-[#A3ABBD]">
                  Score <span className="font-semibold text-[#F4F6FA]">{peakScore.toFixed(3)}</span>
                  {threshold ? (
                    <>
                      {" "}
                      / <span className="text-[#FFEBB9]">{threshold.toFixed(3)}</span>
                    </>
                  ) : null}
                </div>
                {scoreRatio !== null && (
                  <div className="text-[11px] font-semibold text-[#F96246]">
                    {scoreRatio.toFixed(2)}× threshold
                  </div>
                )}
              </div>
            )}
          </div>

          {isHistoricalModel && incidentModel && activeModel && (
            <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-[#38BDF8]/30 bg-[#38BDF8]/10 px-3 py-1.5 text-xs text-[#E0F2FE]">
              <AlertCircle className="h-3.5 w-3.5 shrink-0 text-[#38BDF8]" />
              <span>
                <strong>Historical detector ({incidentModel.toUpperCase()}):</strong> This incident was captured while{" "}
                <span className="font-mono">{incidentModel.toUpperCase()}</span> was active (current engine:{" "}
                <span className="font-mono">{activeModel.toUpperCase()}</span>), so its threshold ratio follows{" "}
                {incidentModel.toUpperCase()}&apos;s single-model calibration rather than 2-of-3 Ensemble rules.
              </span>
            </div>
          )}

          {ruleModelMismatch && primary && incidentAttackType && (
            <div className="mt-2 flex items-center gap-2 rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/10 px-3 py-1.5 text-xs text-[#FFEBB9]">
              <AlertCircle className="h-3.5 w-3.5 shrink-0 text-[#EAB308]" />
              <span>
                <strong>Rule vs. Peak Model Signal:</strong> Incident classification{" "}
                <span className="font-semibold">&ldquo;{incidentAttackType}&rdquo;</span> matched a multi-feature rule across top channels, while the single highest-error channel was{" "}
                <span className="font-mono">{primary.feature}</span> ({inferFeatureHint(primary.feature)}).
              </span>
            </div>
          )}

          {spreadNotice && (
            <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-white/8 bg-[#0B0D14]/80 px-3 py-1.5 text-xs text-[#C5CBD8]">
              <Layers className="h-3.5 w-3.5 shrink-0 text-[#FFEBB9]" />
              <span>{spreadNotice.text}</span>
            </div>
          )}
        </div>
      )}

      {/* Ensemble Voting Breakdown */}
      {showTechnical && ensembleVotes && ensembleRatios && (
        <div className="siem-card-soft flex flex-wrap items-center justify-between gap-2 p-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-[#FFEBB9]">
            Ensemble Consensus ({xai.model_context?.ensemble_vote_count ?? 0}/3 Models Agreed)
          </span>
          <div className="flex flex-wrap gap-2">
            {Object.entries(ensembleRatios).map(([m, ratio]) => {
              const voted = Boolean(ensembleVotes[m]);
              return (
                <span
                  key={m}
                  className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] ${
                    voted
                      ? "border-[#F9103A]/50 bg-[#F9103A]/15 text-[#FFEBB9]"
                      : "border-white/12 bg-white/5 text-[#A3ABBD]"
                  }`}
                >
                  {m.toUpperCase()} {ratio.toFixed(2)}× {voted ? "●" : "○"}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* Horizontal Normalized Deviation Chart (eliminates scale-hiding and truncated labels) */}
      {showTechnical && rows.length > 0 && (
        <div className="siem-card-soft p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-[#C5CBD8]">
                Top Deviating Channels (Relative to Baseline)
              </h4>
              <p className="mt-0.5 text-[11px] text-[#9AA2B5]">
                Normalized by baseline multiple (log scale) so low-count metrics like open ports remain visible beside packet counters.
              </p>
            </div>
            <span className="font-mono text-[11px] text-[#A3ABBD]">Top {rows.length} channels</span>
          </div>

          <div className="space-y-3">
            {rows.map(({ feature: f, meta, mult, logMag }, idx) => {
              const barPct = Math.max(12, Math.min(100, Math.round((logMag / maxLogMag) * 100)));
              const barColor =
                mult.multiple >= 8 || mult.direction === "new"
                  ? "linear-gradient(90deg, #F96246 0%, #F9103A 100%)"
                  : mult.multiple >= 2.5
                    ? "linear-gradient(90deg, #EAB308 0%, #F96246 100%)"
                    : "linear-gradient(90deg, #64748B 0%, #FFEBB9 100%)";

              return (
                <div
                  key={`${f.channel}-${idx}`}
                  className="rounded-lg border border-white/6 bg-[#0B0D14] p-2.5"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="min-w-0">
                      <span className="text-xs font-medium text-[#F4F6FA]">{f.device_name}</span>
                      <span className="ml-1.5 rounded bg-white/6 px-1.5 py-0.5 text-[10px] text-[#A3ABBD]">
                        {formatZoneShort(f.zone)}
                      </span>
                      <span className="ml-2 text-xs text-[#FFEBB9]">{meta.label}</span>
                      <span className="ml-1 font-mono text-[10px] text-[#9AA2B5]">({f.feature})</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5 font-mono text-xs">
                      <span className="font-semibold text-[#F96246]">{mult.display}</span>
                      <span className="text-[11px] text-[#A3ABBD]">{f.contribution_pct.toFixed(1)}% share</span>
                    </div>
                  </div>

                  <div className="mt-2 flex items-center gap-3">
                    <div className="relative h-2.5 flex-1 overflow-hidden rounded-full bg-white/8">
                      <div
                        className="h-full rounded-full transition-all"
                        style={{ width: `${barPct}%`, background: barColor }}
                      />
                    </div>
                    <div className="w-44 shrink-0 text-right font-mono text-[11px]">
                      <span className="text-[#F4F6FA]">{fmtVal(f.observed)}</span>
                      <span className="text-[#9AA2B5]"> obs / </span>
                      <span className="text-[#FFEBB9]">{fmtVal(f.expected)}</span>
                      <span className="text-[#9AA2B5]"> exp{meta.unit ? ` ${meta.unit}` : ""}</span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* GDN Peer Graph Correlations */}
      {showTechnical && neighbors.length > 0 && (
        <div className="siem-card-soft p-3.5">
          <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#C5CBD8]">
            <Network className="h-3.5 w-3.5 text-[#F96246]" />
            GDN Learned Peer Correlations
          </div>
          <div className="flex flex-wrap gap-2">
            {neighbors.map((n) => (
              <span
                key={n.channel}
                className="rounded-full border border-[#F96246]/30 bg-[#F96246]/10 px-3 py-1 text-xs text-[#FFEBB9]"
              >
                {n.device_name} ·{" "}
                <span className="text-[#F4F6FA]">{getFeatureMeta(n.feature).label}</span>{" "}
                <span className="font-mono text-[#F96246]">({n.similarity.toFixed(2)})</span>
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
