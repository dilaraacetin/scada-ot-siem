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
};

export function BenchmarksPage({ benchmark, loading = false }: Props) {
  const [yZoom, setYZoom] = useState<"full" | "zoom">("full");
  const off = benchmark?.offline_benchmark;
  const online = benchmark?.online_evaluation;

  if (loading && !off) {
    return (
      <div className="siem-card p-6 text-sm text-[#A3ABBD]">
        Loading offline benchmark summary and live evaluation metrics...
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

  return (
    <div className="space-y-4">
      <div className="siem-card p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">
              Deep Models vs Classical Baselines — PR-AUC (%) Across Attack Severities
            </h3>
            <p className="text-xs text-[#A3ABBD]">
              Generator: {off.generator} · Seed: {off.seed} · Tolerance-masked threshold-free PR-AUC
            </p>
          </div>

          {/* Y-Axis Zoom Toggle */}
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
              <Legend verticalAlign="top" height={32} wrapperStyle={{ fontSize: "12px" }} />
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

      {/* Transparent Ensemble vs Single-Model Evaluation Note */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#38BDF8]/30 bg-[#38BDF8]/8 px-4 py-3 text-xs text-[#D6DBE6]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#38BDF8]" />
        <p className="leading-relaxed">
          <strong className="text-[#F4F6FA]">Why 2-of-3 Ensemble Voting when LSTM-AE scores 1.000 on synthetic sweeps?</strong>{" "}
          On clean synthetic benchmarks (Severity 1.00), single-model <span className="font-mono text-[#7DD3FC]">LSTM-AE</span> achieves{" "}
          <span className="font-mono text-[#F4F6FA]">1.000</span> Precision and{" "}
          <span className="font-mono text-[#F4F6FA]">1.000</span> Recall.{" "}
          <span className="font-mono text-[#4ADE80]">Ensemble (2-of-3: LSTM-AE + TranAD + GDN)</span> trades a small amount of synthetic recall (0.933) to protect production OT networks against{" "}
          <strong>single-model false-positive spikes</strong> during out-of-distribution sensor glitches — requiring at least 2 distinct architectures to concur (unless a single model exceeds 2.5× its calibrated threshold).
        </p>
      </div>

      <div className="siem-card p-5">
        <h3 className="mb-3 text-[15px] font-medium text-[#F4F6FA]">
          Severity {fullSev} Detailed Comparison
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-[#A3ABBD]">
              <tr>
                <th className="py-2 pr-4">Model</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4 text-right">PR-AUC</th>
                <th className="py-2 pr-4 text-right">ROC-AUC</th>
                <th className="py-2 pr-4 text-right">Point F1</th>
                <th className="py-2 pr-4 text-right">Precision</th>
                <th className="py-2 pr-4 text-right">Recall</th>
                <th className="py-2 text-right">Latency (ms)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {methods.map((m) => {
                const v = fullRow[m];
                const fmt = (x: number | null) => (x === null ? "N/A" : x.toFixed(3));
                const swatch = LINE_COLORS[m] ?? "#C5CBD8";
                return (
                  <tr key={m} className="hover:bg-white/[0.02]">
                    <td className="py-2.5 pr-4 font-semibold text-[#F4F6FA]">
                      <span className="inline-flex items-center gap-2">
                        <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: swatch }} />
                        {v.display_name ?? m.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4">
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
                    <td className="py-2.5 pr-4 text-right font-mono font-semibold text-[#4ADE80]">
                      {fmt(v.pr_auc)}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono text-[#E4E8F0]">{fmt(v.roc_auc)}</td>
                    <td className="py-2.5 pr-4 text-right font-mono font-semibold text-[#7DD3FC]">
                      {fmt(v.f1)}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono text-[#D6DBE6]">{fmt(v.precision)}</td>
                    <td className="py-2.5 pr-4 text-right font-mono text-[#D6DBE6]">{fmt(v.recall)}</td>
                    <td className="py-2.5 text-right font-mono text-[#A3ABBD]">{v.ms_per_step.toFixed(1)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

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
