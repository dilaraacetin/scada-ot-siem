import { Lock, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

import { SiemApiClient } from "../api/client";
import type { AnomalyStatus, AuditRecord, ModelName, SuppressionRule } from "../api/types";

interface Props {
  client: SiemApiClient;
  status: AnomalyStatus | null;
  auditLogs: AuditRecord[];
  suppressions: SuppressionRule[];
  isAdmin: boolean;
  apiKey: string;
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
  suppressions,
  isAdmin,
  apiKey,
  onApiKeyChange,
  onRefresh,
}: Props) {
  const [model, setModel] = useState<ModelName>(status?.active_model ?? "gdn");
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
    <div className="space-y-4">
      {!isAdmin && (
        <div className="flex items-center gap-2 rounded-xl border border-[#F96246]/35 bg-[#F96246]/10 px-4 py-2.5 text-xs text-[#FFEBB9]">
          <Lock className="h-4 w-4 shrink-0 text-[#F96246]" />
          <span>
            <strong>Read-only Engine Configuration (Analyst role):</strong> Engine settings, threshold calibration, and
            state reset are locked to <strong>Admin</strong> sessions. Suppression rule management remains active for
            Analysts.
          </span>
        </div>
      )}

      {msg && (
        <div className="rounded-xl border border-[#F96246]/40 bg-[#F96246]/12 px-4 py-2.5 text-sm text-[#FFEBB9]">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className={`siem-card space-y-4 p-5 ${!isAdmin ? "opacity-70" : ""}`}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">Detection Engine &amp; Telemetry Source</h3>
            <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/5 px-2.5 py-0.5 text-[10px] font-medium text-[#C5CBD8]">
              {!isAdmin && <Lock className="h-3 w-3 text-[#F96246]" />}
              {isAdmin ? "Admin" : "Locked · Admin Only"}
            </span>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-[#A3ABBD]">Active Anomaly Model</label>
            <select
              disabled={!isAdmin}
              value={model}
              onChange={(e) => setModel(e.target.value as ModelName)}
              className="w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] focus:border-[#F96246] focus:outline-none disabled:cursor-not-allowed"
            >
              {MODELS.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-[#A3ABBD]">Telemetry Source</label>
            <select
              disabled={!isAdmin}
              value={mode}
              onChange={(e) => setMode(e.target.value as "remote" | "lab")}
              className="w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] focus:border-[#F96246] focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="remote">Remote Realistic (AR(1) + Correlated OT Generator)</option>
              <option value="lab">Lab Real (Live SNMP + Cross-Platform Ping + Syslog)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-[#A3ABBD]">SOAR / SIEM Webhook URL (optional)</label>
            <input
              disabled={!isAdmin}
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder="https://hooks.example.com/ot-siem"
              className="w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none disabled:cursor-not-allowed"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              disabled={!isAdmin}
              onClick={() =>
                runAction(
                  () => client.updateConfig({ active_model: model, project_mode: mode, webhook_url: webhookUrl }),
                  "Engine configuration updated."
                )
              }
              className="rounded-lg bg-[#F4F6FA] px-4 py-2 text-xs font-semibold text-[#090B11] transition hover:bg-[#FFEBB9] disabled:cursor-not-allowed disabled:opacity-40"
            >
              Save Engine Settings
            </button>
            <button
              disabled={!isAdmin}
              onClick={() =>
                runAction(() => client.resetState(true), "History reset; fresh normal baseline calibration started.")
              }
              className="rounded-lg border border-[#F9103A]/45 bg-[#F9103A]/15 px-4 py-2 text-xs font-semibold text-[#FFEBB9] transition hover:bg-[#F9103A]/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Reset &amp; Recalibrate
            </button>
          </div>
        </div>

        <div className={`siem-card space-y-4 p-5 ${!isAdmin ? "opacity-70" : ""}`}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">Threshold Calibration</h3>
            <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/5 px-2.5 py-0.5 text-[10px] font-medium text-[#C5CBD8]">
              {!isAdmin && <Lock className="h-3 w-3 text-[#F96246]" />}
              {isAdmin ? "Admin" : "Locked · Admin Only"}
            </span>
          </div>

          <p className="text-xs text-[#A3ABBD]">
            Compute and apply a new detection threshold from collected normal baseline windows using Robust Percentile or
            Extreme Value POT (Generalized Pareto Distribution).
          </p>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-[#A3ABBD]">Calibration Method</label>
              <select
                disabled={!isAdmin}
                value={calMethod}
                onChange={(e) => setCalMethod(e.target.value as "robust_percentile" | "pot")}
                className="mt-1 w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] disabled:cursor-not-allowed"
              >
                <option value="robust_percentile">Robust Percentile + 3σ</option>
                <option value="pot">POT (Extreme Value GPD)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-[#A3ABBD]">Percentile ({pct}%)</label>
              <input
                disabled={!isAdmin}
                type="number"
                min={90}
                max={99.99}
                step={0.1}
                value={pct}
                onChange={(e) => setPct(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] disabled:cursor-not-allowed"
              />
            </div>
          </div>

          <div className="rounded-lg border border-white/8 bg-[#0C0E15] px-3 py-2 text-xs text-[#A3ABBD]">
            Current threshold for <span className="font-mono uppercase text-[#F4F6FA]">{model}</span>:{" "}
            <span className="font-mono text-[#FFEBB9]">
              {status?.threshold ? status.threshold.toFixed(4) : "Not calibrated yet"}
            </span>
            {" · "}Windows collected: <span className="font-mono text-[#F4F6FA]">{status?.total_scores ?? 0}</span>
          </div>

          <button
            disabled={!isAdmin || (status?.total_scores ?? 0) < 30}
            title={
              (status?.total_scores ?? 0) < 30
                ? "At least 30 baseline windows must be collected before manual calibration"
                : "Compute and apply threshold from collected baseline windows"
            }
            onClick={() =>
              runAction(
                () => client.calibrate({ model, pct, method: calMethod, apply: true }),
                `Applied ${calMethod} calibration to ${model.toUpperCase()}.`
              )
            }
            className="rounded-lg border border-[#38BDF8]/40 bg-[#38BDF8]/12 px-4 py-2 text-xs font-semibold text-[#E0F2FE] transition hover:bg-[#38BDF8]/22 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {(status?.total_scores ?? 0) < 30
              ? `Collect ≥ 30 Windows First (${status?.total_scores ?? 0}/30)`
              : "Calibrate & Apply Threshold Now"}
          </button>
        </div>
      </div>

      <div className="siem-card p-5">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">
              Active False-Positive Suppression &amp; Maintenance Rules ({suppressions.length})
            </h3>
            <p className="text-xs text-[#A3ABBD]">
              Timed rules created from False Positive triage or OT Assets maintenance mute — matching alerts are suppressed
              automatically.
            </p>
          </div>
        </div>
        {suppressions.length === 0 ? (
          <p className="text-xs text-[#A3ABBD]">
            No active suppression rules. Mark an incident as False Positive or mute a zone/device in OT Assets to create
            one.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/10 text-[#A3ABBD]">
                <tr>
                  <th className="py-1.5 pr-3">Type</th>
                  <th className="py-1.5 pr-3">Scope</th>
                  <th className="py-1.5 pr-3">Reason</th>
                  <th className="py-1.5 pr-3">Remaining</th>
                  <th className="py-1.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {suppressions.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 pr-3 font-mono text-[#F96246]">{r.rule_type}</td>
                    <td className="py-2 pr-3 text-[#E4E8F0]">
                      {r.zone || (r.device_id ? `Device #${r.device_id}` : "Global")}
                      {r.feature ? ` · ${r.feature}` : ""}
                      {r.attack_type ? ` (${r.attack_type})` : ""}
                    </td>
                    <td className="py-2 pr-3 text-[#C5CBD8]">{r.reason}</td>
                    <td className="py-2 pr-3 font-mono text-[#FFEBB9]">{r.remaining_minutes}m</td>
                    <td className="py-2 text-right">
                      <button
                        onClick={() =>
                          runAction(() => client.deleteSuppression(r.id), `Suppression rule #${r.id} removed.`)
                        }
                        className="inline-flex items-center gap-1 rounded border border-white/12 px-2 py-0.5 text-[11px] text-[#E4E8F0] hover:border-[#F9103A] hover:text-[#F9103A]"
                      >
                        <Trash2 className="h-3 w-3" />
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <details className="siem-card p-4">
        <summary className="cursor-pointer text-xs font-medium text-[#A3ABBD] hover:text-[#F4F6FA]">
          Custom API Key Override (for production deployments; replaces Demo Role switcher)
        </summary>
        <div className="mt-3 flex flex-wrap gap-2">
          <input
            type="password"
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            className="min-w-72 flex-1 rounded-lg border border-white/12 bg-[#0A0C12] p-2 font-mono text-sm text-[#F4F6FA]"
          />
          <button
            onClick={() => {
              onApiKeyChange(keyInput.trim());
              setMsg("API key updated for this browser session.");
            }}
            className="rounded-lg border border-white/12 bg-white/5 px-4 py-2 text-xs font-semibold text-[#F4F6FA] hover:border-[#F96246]"
          >
            Apply API Key
          </button>
        </div>
      </details>

      <div className="siem-card p-5">
        <h3 className="mb-3 text-[15px] font-medium text-[#F4F6FA]">Immutable Audit Trail</h3>
        <div className="max-h-60 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-[#A3ABBD]">
              <tr>
                <th className="py-1.5 pr-3">Time (UTC)</th>
                <th className="py-1.5 pr-3">Actor / Role</th>
                <th className="py-1.5 pr-3">Action</th>
                <th className="py-1.5 pr-3">Target</th>
                <th className="py-1.5">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {auditLogs.map((a) => (
                <tr key={a.id}>
                  <td className="py-1.5 pr-3 font-mono text-[#A3ABBD]">
                    {a.timestamp.slice(0, 19).replace("T", " ")}
                  </td>
                  <td className="py-1.5 pr-3 text-[#E4E8F0]">
                    {a.actor} <span className="text-[#9AA2B5]">({a.role})</span>
                  </td>
                  <td className="py-1.5 pr-3 font-mono text-[#F96246]">{a.action}</td>
                  <td className="py-1.5 pr-3 font-mono text-[#A3ABBD]">{a.target || "-"}</td>
                  <td className="py-1.5 text-[#D6DBE6]">{a.detail || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
