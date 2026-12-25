import { Lock } from "lucide-react";
import { useEffect, useState } from "react";

import { SiemApiClient } from "../api/client";
import type { AnomalyStatus, AuditRecord, ModelName } from "../api/types";
import { PageHeader } from "../components/layout/PageHeader";

interface Props {
  client: SiemApiClient;
  status: AnomalyStatus | null;
  auditLogs: AuditRecord[];
  isAdmin: boolean;
  apiKey: string;
  activeSubTab: string;
  onSubTabChange: (sub: string) => void;
  onApiKeyChange: (next: string) => void;
  onRefresh: () => Promise<void>;
}

const MODELS: { id: ModelName; label: string }[] = [
  { id: "ensemble", label: "Ensemble (2-of-3 Consensus: LSTM-AE + TranAD + GDN)" },
  { id: "gdn", label: "GDN (Graph Deviation Network)" },
  { id: "tranad", label: "TranAD (Focus-Score Transformer)" },
  { id: "lstmae", label: "LSTM-AE (Sequence Autoencoder)" },
  { id: "anomtrans", label: "Anomaly Transformer" },
];

export function SettingsPage({
  client,
  status,
  auditLogs,
  isAdmin,
  apiKey,
  activeSubTab,
  onSubTabChange,
  onApiKeyChange,
  onRefresh,
}: Props) {
  const subTab = activeSubTab === "audit" ? "audit" : "engine";

  const [model, setModel] = useState<ModelName>(status?.active_model ?? "ensemble");
  const [mode, setMode] = useState<"remote" | "lab">(status?.project_mode ?? "remote");
  const [calMethod, setCalMethod] = useState<"robust_percentile" | "pot">("robust_percentile");
  const [pct, setPct] = useState<number>(99.5);
  const [webhookUrl, setWebhookUrl] = useState<string>(status?.webhook_url ?? "");
  const [keyInput, setKeyInput] = useState<string>(apiKey);
  const [msg, setMsg] = useState<string>("");

  useEffect(() => {
    if (status?.active_model) setModel(status.active_model);
    if (status?.project_mode) setMode(status.project_mode);
    if (status?.webhook_url !== undefined) setWebhookUrl(status.webhook_url);
  }, [status?.active_model, status?.project_mode, status?.webhook_url]);

  useEffect(() => {
    setKeyInput(apiKey);
  }, [apiKey]);

  async function runAction(fn: () => Promise<unknown>, successText: string) {
    setMsg("");
    try {
      await fn();
      await onRefresh();
      setMsg(successText);
    } catch (err) {
      setMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Settings & Audit"
        subtitle="Detection engine configuration, threshold calibration, session credentials, and immutable audit trail"
        subTabs={[
          { id: "engine", label: "Engine & Calibration" },
          { id: "audit", label: "Access & Audit Trail", count: auditLogs.length },
        ]}
        activeSubTab={subTab}
        onSubTabChange={onSubTabChange}
      />

      {!isAdmin && subTab === "engine" && (
        <div className="flex items-center gap-2 rounded-xl border border-white/15 bg-white/[0.05] px-4 py-2.5 text-xs text-[#E4E4E7]">
          <Lock className="h-4 w-4 shrink-0 text-[#E4E4E7]" />
          <span>
            <strong>Read-only (Analyst session):</strong> Engine configuration, calibration, and reset require{" "}
            <strong>Admin</strong> privileges. Switch role in the bottom-left sidebar footer.
          </span>
        </div>
      )}

      {msg && (
        <div className="rounded-xl border border-white/18 bg-white/[0.06] px-4 py-2.5 text-xs text-[#E4E4E7]">
          {msg}
        </div>
      )}

      {subTab === "engine" ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className={`siem-card space-y-4 p-5 ${!isAdmin ? "opacity-75" : ""}`}>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-[14px] font-semibold text-[#FAFAFA]">Detection Engine &amp; Telemetry Source</h2>
              <span className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[10px] font-medium text-[#D4D4D8]">
                {!isAdmin && <Lock className="h-3 w-3 text-[#E4E4E7]" />}
                {isAdmin ? "Admin" : "Locked"}
              </span>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs text-[#939CB0]">Active Anomaly Model</label>
              <select
                disabled={!isAdmin}
                value={model}
                onChange={(e) => setModel(e.target.value as ModelName)}
                className="w-full rounded-lg border border-white/[0.09] bg-[#09090B] p-2 text-sm text-[#FAFAFA] focus:border-white/30 focus:outline-none disabled:cursor-not-allowed"
              >
                {MODELS.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs text-[#939CB0]">Telemetry Source</label>
              <select
                disabled={!isAdmin}
                value={mode}
                onChange={(e) => setMode(e.target.value as "remote" | "lab")}
                className="w-full rounded-lg border border-white/[0.09] bg-[#09090B] p-2 text-sm text-[#FAFAFA] focus:border-white/30 focus:outline-none disabled:cursor-not-allowed"
              >
                <option value="remote">Remote Realistic (AR(1) + Correlated OT Generator)</option>
                <option value="lab">Lab Real (Live SNMP + Cross-Platform Ping + Syslog)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs text-[#939CB0]">SOAR / SIEM Webhook URL (SSRF-validated)</label>
              <input
                disabled={!isAdmin}
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder="https://hooks.example.com/ot-siem"
                className="w-full rounded-lg border border-white/[0.09] bg-[#09090B] p-2 text-sm text-[#FAFAFA] placeholder-[#667085] focus:border-white/30 focus:outline-none disabled:cursor-not-allowed"
              />
            </div>

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                disabled={!isAdmin}
                onClick={() =>
                  runAction(
                    () => client.updateConfig({ active_model: model, project_mode: mode, webhook_url: webhookUrl }),
                    "Engine configuration updated."
                  )
                }
                className="rounded-lg bg-[#FAFAFA] px-4 py-2 text-xs font-semibold text-[#09090B] transition hover:bg-[#E4E4E7] disabled:cursor-not-allowed disabled:opacity-40"
              >
                Save Engine Settings
              </button>
              <button
                disabled={!isAdmin}
                onClick={() =>
                  runAction(() => client.resetState(true), "History reset; fresh normal baseline calibration started.")
                }
                className="rounded-lg border border-[#EF4444]/45 bg-[#EF4444]/14 px-4 py-2 text-xs font-semibold text-[#FCA5A5] transition hover:bg-[#EF4444]/24 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Reset &amp; Recalibrate
              </button>
            </div>
          </div>

          <div className={`siem-card space-y-4 p-5 ${!isAdmin ? "opacity-75" : ""}`}>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-[14px] font-semibold text-[#FAFAFA]">Threshold Calibration</h2>
              <span className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[10px] font-medium text-[#D4D4D8]">
                {!isAdmin && <Lock className="h-3 w-3 text-[#E4E4E7]" />}
                {isAdmin ? "Admin" : "Locked"}
              </span>
            </div>

            <p className="text-xs leading-relaxed text-[#71717A]">
              Compute and apply a detection threshold strictly from normal baseline windows using Robust Percentile + 3σ
              or Extreme Value POT (Generalized Pareto Distribution).
            </p>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-[#939CB0]">Calibration Method</label>
                <select
                  disabled={!isAdmin}
                  value={calMethod}
                  onChange={(e) => setCalMethod(e.target.value as "robust_percentile" | "pot")}
                  className="mt-1 w-full rounded-lg border border-white/[0.09] bg-[#09090B] p-2 text-sm text-[#FAFAFA] disabled:cursor-not-allowed"
                >
                  <option value="robust_percentile">Robust Percentile + 3σ</option>
                  <option value="pot">POT (Extreme Value GPD)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-[#939CB0]">Percentile ({pct}%)</label>
                <input
                  disabled={!isAdmin}
                  type="number"
                  min={90}
                  max={99.99}
                  step={0.1}
                  value={pct}
                  onChange={(e) => setPct(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-white/[0.09] bg-[#09090B] p-2 text-sm text-[#FAFAFA] disabled:cursor-not-allowed"
                />
              </div>
            </div>

            <div className="rounded-lg border border-white/[0.07] bg-[#09090B] px-3 py-2.5 text-xs text-[#939CB0]">
              Current threshold for <span className="font-mono uppercase text-[#FAFAFA]">{model}</span>:{" "}
              <span className="font-mono text-[#E4E4E7]">
                {status?.threshold ? status.threshold.toFixed(4) : "Not calibrated yet"}
              </span>
              {" · "}Collected: <span className="font-mono text-[#FAFAFA]">{status?.total_scores ?? 0}</span> windows
            </div>

            <button
              disabled={!isAdmin || (status?.total_scores ?? 0) < 30}
              onClick={() =>
                runAction(
                  () => client.calibrate({ model, pct, method: calMethod, apply: true }),
                  `Applied ${calMethod} calibration to ${model.toUpperCase()}.`
                )
              }
              className="rounded-lg border border-white/20 bg-white/[0.08] px-4 py-2 text-xs font-semibold text-[#FAFAFA] transition hover:bg-white/[0.12] disabled:cursor-not-allowed disabled:opacity-40"
            >
              {(status?.total_scores ?? 0) < 30
                ? `Collect ≥ 30 Windows First (${status?.total_scores ?? 0}/30)`
                : "Calibrate & Apply Threshold Now"}
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          <div className="siem-card p-5">
            <h2 className="text-[14px] font-semibold text-[#FAFAFA]">Custom API Key Override</h2>
            <p className="mt-0.5 text-xs text-[#71717A]">
              For production deployments — replaces the Demo RBAC role switcher and sends keys strictly via{" "}
              <code>X-API-Key</code> header.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <input
                type="password"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                className="min-w-72 flex-1 rounded-lg border border-white/[0.09] bg-[#09090B] p-2 font-mono text-sm text-[#FAFAFA]"
              />
              <button
                onClick={() => {
                  onApiKeyChange(keyInput.trim());
                  setMsg("API key updated for this browser session.");
                }}
                className="rounded-lg border border-white/12 bg-white/[0.05] px-4 py-2 text-xs font-semibold text-[#FAFAFA] transition hover:border-white/30"
              >
                Apply API Key
              </button>
            </div>
          </div>

          <div className="siem-card p-5">
            <h2 className="mb-3 text-[14px] font-semibold text-[#FAFAFA]">
              Immutable Audit Trail ({auditLogs.length})
            </h2>
            <div className="max-h-[420px] overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/[0.08] text-[#7D869B]">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Time (UTC)</th>
                    <th className="py-2 pr-3 font-medium">Actor / Role</th>
                    <th className="py-2 pr-3 font-medium">Action</th>
                    <th className="py-2 pr-3 font-medium">Target</th>
                    <th className="py-2 font-medium">Detail</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05]">
                  {auditLogs.map((a) => (
                    <tr key={a.id} className="hover:bg-white/[0.02]">
                      <td className="py-2.5 pr-3 font-mono text-[#71717A]">
                        {a.timestamp.slice(0, 19).replace("T", " ")}
                      </td>
                      <td className="py-2.5 pr-3 text-[#E4E4E7]">
                        {a.actor} <span className="text-[#7D869B]">({a.role})</span>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#E4E4E7]">{a.action}</td>
                      <td className="py-2.5 pr-3 font-mono text-[#939CB0]">{a.target || "—"}</td>
                      <td className="py-2.5 text-[#D4D4D8]">{a.detail || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
