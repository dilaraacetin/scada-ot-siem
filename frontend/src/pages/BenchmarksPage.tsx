import { Info } from "lucide-react";
import { useState } from "react";
import {
  CartesianGrid,
  Label,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { BenchmarkResponse } from "../api/types";

interface Props {
  benchmark: BenchmarkResponse | null;
  loading?: boolean;
}

// Categorical analytics palette intentionally distinct from hazard/severity reds & oranges
const LINE_COLORS: Record<string, string> = {
  ensemble: "#22C55E",
  lstmae: "#38BDF8",
  anomtrans: "#A855F7",
  tranad: "#FACC15",
  gdn: "#E2E8F0",
  isoforest: "#94A3B8",
  pca: "#64748B",
  mad: "#475569",
  random: "#334155",
};

function fmtMeanCi(mean: number | null | undefined, ci: number | null | undefined, decimals = 3): string {
  if (mean === null || mean === undefined) return "N/A";
  const base = mean.toFixed(decimals);
  if (ci !== null && ci !== undefined && ci > 0) {
    return `${base} ±${ci.toFixed(decimals)}`;
  }
  return base;
}

export function BenchmarksPage({ benchmark, loading = false }: Props) {
  const [yZoom, setYZoom] = useState<"full" | "zoom">("full");
  const off = benchmark?.offline_benchmark;
  const online = benchmark?.online_evaluation;

  if (loading && !off) {
    return (
      <div className="siem-card p-6 text-sm text-[#A3ABBD]">
        Loading multi-seed benchmark summary and live evaluation metrics...
      </div>
    );
  }

  if (!off) {
    return (
      <div className="siem-card p-6 text-sm text-[#A3ABBD]">
        No offline benchmark artifact found. Run <code>python -m app.ml.sweep</code> to generate one.
      </div>
    );
  }

  const methods = Object.keys(off.results[off.severities[0]] ?? {});
  const chartData = off.severities.map((sev) => {
    const row: Record<string, string | number> = { severity: sev };
    for (const m of methods) {
      row[m] = Number(((off.results[sev]?.[m]?.pr_auc ?? 0) * 100).toFixed(1));
    }
    return row;
  });

  const fullSev = off.severities[off.severities.length - 1];
  const fullRow = off.results[fullSev] ?? {};
  const nSeeds = off.n_seeds ?? 1;
  const totalAttackWindows = off.total_attack_windows_evaluated ?? 30;
  const ablationEntries = off.ablation ? Object.entries(off.ablation) : [];
  const benignEntries = off.benign_fp_test ? Object.entries(off.benign_fp_test) : [];

  return (
    <div className="space-y-4">
      <div className="siem-card p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">
              Deep Models vs Classical &amp; Random Baselines — PR-AUC (%) Across Attack Severities
            </h3>
            <p className="text-xs text-[#A3ABBD]">
              {nSeeds} independent seeds · {totalAttackWindows} attack windows · 95% Confidence Intervals · VUS-PR &amp; Point-Wise Metrics (no PA inflation)
            </p>
          </div>

          <div className="inline-flex items-center rounded-lg border border-white/12 bg-[#0A0C12] p-0.5 text-[11px]">
            <button
              onClick={() => setYZoom("full")}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                yZoom === "full" ? "bg-white/12 text-[#F4F6FA]" : "text-[#9AA2B5] hover:text-[#F4F6FA]"
              }`}
            >
              Y: 0–100% (Full)
            </button>
            <button
              onClick={() => setYZoom("zoom")}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                yZoom === "zoom" ? "bg-[#38BDF8]/20 text-[#7DD3FC]" : "text-[#9AA2B5] hover:text-[#F4F6FA]"
              }`}
            >
              Y: 60–100% (Zoom Top)
            </button>
          </div>
        </div>

        <div className="h-80 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={chartData} margin={{ top: 10, right: 24, left: 10, bottom: 24 }}>
              <CartesianGrid strokeDasharray="3 4" stroke="rgba(244,246,250,0.08)" />
              <XAxis dataKey="severity" stroke="#A3ABBD" fontSize={11} tickLine={false}>
                <Label
                  value="Attack Severity (0.05 = subtle stealth → 1.00 = full intensity)"
                  position="insideBottom"
                  offset={-14}
                  fill="#A3ABBD"
                  fontSize={11}
                />
              </XAxis>
              <YAxis
                domain={yZoom === "zoom" ? [60, 100] : [0, 100]}
                allowDataOverflow={yZoom === "zoom"}
                stroke="#A3ABBD"
                fontSize={11}
                unit="%"
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#0D1017",
                  border: "1px solid rgba(244,246,250,0.14)",
                  borderRadius: "10px",
                  fontSize: "12px",
                }}
              />
              <Legend verticalAlign="top" height={46} wrapperStyle={{ fontSize: "12px" }} />
              {methods.map((m) => (
                <Line
                  key={m}
                  type="monotone"
                  dataKey={m}
                  stroke={LINE_COLORS[m] ?? "#C5CBD8"}
                  strokeWidth={fullRow[m]?.kind === "deep" ? 2.4 : 1.4}
                  strokeDasharray={fullRow[m]?.kind === "baseline" ? "5 4" : undefined}
                  dot={{ r: fullRow[m]?.kind === "deep" ? 3 : 2 }}
                  name={fullRow[m]?.display_name ?? m.toUpperCase()}
                />
              ))}
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Transparent Evaluation Methodology Callout */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#38BDF8]/30 bg-[#38BDF8]/8 px-4 py-3 text-xs text-[#D6DBE6]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#38BDF8]" />
        <p className="leading-relaxed">
          <strong className="text-[#F4F6FA]">Evaluation Rigor ({nSeeds} Seeds · 95% CI):</strong>{" "}
          Primary ranking uses range-buffered <span className="font-mono text-[#4ADE80]">VUS-PR</span> (TSB-AD standard) and point-wise{" "}
          <span className="font-mono text-[#7DD3FC]">PR-AUC / F1</span> rather than Point-Adjusted F1 (which can inflate random baselines — see{" "}
          <span className="font-mono text-[#C5CBD8]">Random Control</span> below). The{" "}
          <strong>Ensemble Ablation</strong> and <strong>Benign Operational Fault FP Stress Test</strong> directly quantify each model&apos;s contribution and false-alarm resilience under harmless OT maintenance blips.
        </p>
      </div>

      <div className="siem-card p-5">
        <h3 className="mb-3 text-[15px] font-medium text-[#F4F6FA]">
          Severity {fullSev} Comparison ({nSeeds}-Seed Mean ± 95% CI)
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-[#A3ABBD]">
              <tr>
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3 text-right">VUS-PR</th>
                <th className="py-2 pr-3 text-right">PR-AUC</th>
                <th className="py-2 pr-3 text-right">Point F1</th>
                <th className="py-2 pr-3 text-right">Event Recall</th>
                <th className="py-2 pr-3 text-right">FA / hr</th>
                <th className="py-2 text-right">ms/step</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {methods.map((m) => {
                const v = fullRow[m];
                const swatch = LINE_COLORS[m] ?? "#C5CBD8";
                return (
                  <tr key={m} className="hover:bg-white/[0.02]">
                    <td className="py-2.5 pr-3 font-semibold text-[#F4F6FA]">
                      <span className="inline-flex items-center gap-2">
                        <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: swatch }} />
                        {v.display_name ?? m.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                          v.kind === "deep"
                            ? "bg-[#38BDF8]/15 text-[#7DD3FC]"
                            : "bg-white/8 text-[#A3ABBD]"
                        }`}
                      >
                        {v.kind}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono font-semibold text-[#4ADE80]">
                      {fmtMeanCi(v.vus_pr, v.vus_pr_ci95)}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono text-[#E4E8F0]">
                      {fmtMeanCi(v.pr_auc, v.pr_auc_ci95)}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono font-semibold text-[#7DD3FC]">
                      {fmtMeanCi(v.f1, v.f1_ci95)}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono text-[#D6DBE6]">
                      {v.event_recall !== null && v.event_recall !== undefined ? v.event_recall.toFixed(3) : "N/A"}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono text-[#FFEBB9]">
                      {v.false_alarm_rate_per_hour !== null ? v.false_alarm_rate_per_hour.toFixed(2) : "N/A"}
                    </td>
                    <td className="py-2.5 text-right font-mono text-[#A3ABBD]">{v.ms_per_step.toFixed(2)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Ensemble Ablation + Benign Operational Fault FP Test */}
      {(ablationEntries.length > 0 || benignEntries.length > 0) && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {ablationEntries.length > 0 && (
            <div className="siem-card p-5">
              <h3 className="mb-1 text-[15px] font-medium text-[#F4F6FA]">
                Ensemble Ablation Study (Leave-One-Member-Out)
              </h3>
              <p className="mb-3 text-xs text-[#A3ABBD]">
                Quantifies each model&apos;s marginal impact on Severity {fullSev} across {nSeeds} seeds.
              </p>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-white/10 text-[#A3ABBD]">
                    <tr>
                      <th className="py-1.5 pr-3">Configuration</th>
                      <th className="py-1.5 pr-3 text-right">VUS-PR</th>
                      <th className="py-1.5 pr-3 text-right">Point F1</th>
                      <th className="py-1.5 text-right">FA/hr</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {ablationEntries.map(([k, v]) => (
                      <tr key={k}>
                        <td className="py-2 pr-3 font-medium text-[#F4F6FA]">{v.display_name ?? k}</td>
                        <td className="py-2 pr-3 text-right font-mono text-[#4ADE80]">
                          {fmtMeanCi(v.vus_pr, v.vus_pr_ci95)}
                        </td>
                        <td className="py-2 pr-3 text-right font-mono text-[#7DD3FC]">
                          {fmtMeanCi(v.f1, v.f1_ci95)}
                        </td>
                        <td className="py-2 text-right font-mono text-[#FFEBB9]">
                          {v.false_alarm_rate_per_hour !== null ? v.false_alarm_rate_per_hour.toFixed(2) : "N/A"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {benignEntries.length > 0 && (
            <div className="siem-card p-5">
              <h3 className="mb-1 text-[15px] font-medium text-[#F4F6FA]">
                Benign Operational Fault FP Stress Test
              </h3>
              <p className="mb-3 text-xs text-[#A3ABBD]">
                600-min attack-free telemetry with 6 harmless OT maintenance/poll/flap blips per seed ({nSeeds} seeds).
              </p>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-white/10 text-[#A3ABBD]">
                    <tr>
                      <th className="py-1.5 pr-3">Detector</th>
                      <th className="py-1.5 pr-3 text-right">Mean FPs / 10h</th>
                      <th className="py-1.5 text-right">False Alarms / hr</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/5">
                    {benignEntries.map(([k, v]) => (
                      <tr key={k}>
                        <td className="py-2 pr-3 font-medium text-[#F4F6FA]">{v.display_name}</td>
                        <td className="py-2 pr-3 text-right font-mono text-[#E4E8F0]">
                          {fmtMeanCi(v.mean_fp_count, v.fp_count_ci95, 2)}
                        </td>
                        <td className="py-2 text-right font-mono font-semibold text-[#4ADE80]">
                          {fmtMeanCi(v.mean_fp_per_hour, v.fp_per_hour_ci95, 2)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {online && (
        <div className="siem-card p-5">
          <h3 className="mb-3 text-[15px] font-medium text-[#F4F6FA]">
            Live Session Metrics ({online.model.toUpperCase()})
          </h3>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="siem-card-soft p-3.5">
              <div className="text-xs text-[#A3ABBD]">Evaluated Windows</div>
              <div className="mt-1 font-mono text-lg font-semibold text-[#F4F6FA]">
                {online.metrics.n_steps}
              </div>
            </div>
            <div className="siem-card-soft p-3.5">
              <div className="text-xs text-[#A3ABBD]">Live F1</div>
              <div className="mt-1 font-mono text-lg font-semibold text-[#7DD3FC]">
                {online.metrics.point.f1?.toFixed(3) ?? "N/A"}
              </div>
            </div>
            <div className="siem-card-soft p-3.5">
              <div className="text-xs text-[#A3ABBD]">TP / FP / FN</div>
              <div className="mt-1 font-mono text-lg font-semibold text-[#F4F6FA]">
                {online.metrics.confusion.tp} / {online.metrics.confusion.fp} / {online.metrics.confusion.fn}
              </div>
            </div>
            <div className="siem-card-soft p-3.5">
              <div className="text-xs text-[#A3ABBD]">False Alarms / hr</div>
              <div className="mt-1 font-mono text-lg font-semibold text-[#FFEBB9]">
                {online.metrics.false_alarm_rate_per_hour?.toFixed(2) ?? "N/A"}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
