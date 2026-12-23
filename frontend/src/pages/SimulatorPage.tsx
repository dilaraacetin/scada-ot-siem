import { ArrowUpRight, FlaskConical, Lock, Play } from "lucide-react";
import { useState } from "react";

import { SiemApiClient, severityBadgeClass } from "../api/client";
import type { AnomalyStatus, IncidentRecord } from "../api/types";
import { formatHits, formatRelativeTime, formatStatusLabel } from "../utils/format";

interface Props {
  client: SiemApiClient;
  status: AnomalyStatus | null;
  incidents: IncidentRecord[];
  isAdmin: boolean;
  onInspectIncident: (id: number) => void;
  onRefresh: () => Promise<void>;
}

export function SimulatorPage({
  client,
  status,
  incidents,
  isAdmin,
  onInspectIncident,
  onRefresh,
}: Props) {
  const [attackType, setAttackType] = useState<string>(
    status?.attack_scenarios?.[0] ?? "Modbus Write Command Anomaly"
  );
  const [severity, setSeverity] = useState<number>(1.0);
  const [duration, setDuration] = useState<number>(2);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string>("");

  const simulatedIncidents = incidents.filter((i) => i.is_simulated).slice(0, 8);

  const isCalibrating = Boolean(status?.calibration_mode);
  const canTrigger = isAdmin && !isCalibrating && !busy;
  const severityLabel =
    severity >= 1.25
      ? "Extreme (stress test)"
      : severity >= 0.85
        ? "Full intensity"
        : severity >= 0.35
          ? "Moderate"
          : "Subtle (stealthy)";

  async function handleTrigger() {
    if (!canTrigger) return;
    setBusy(true);
    setMsg("");
    try {
      const res = await client.simulateAttack({ attack_type: attackType, severity, duration });
      await onRefresh();
      setMsg(
        `Drill injected: ${attackType} (${duration}m, severity ${severity.toFixed(2)}) · ${res.count} telemetry windows scored. Any generated incidents are tagged SIMULATED.`
      );
    } catch (err) {
      setMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#A855F7]/35 bg-[#A855F7]/10 px-4 py-3 text-xs text-[#E9D5FF]">
        <div className="flex items-center gap-2">
          <FlaskConical className="h-4 w-4 shrink-0 text-[#C084FC]" />
          <span>
            <strong>Controlled Red-Team Sandbox:</strong> Attacks triggered here are permanently tagged{" "}
            <span className="rounded bg-[#A855F7]/25 px-1.5 py-0.5 font-mono text-[10px] font-semibold">
              SIMULATED
            </span>{" "}
            in the incident queue and audit trail so drills are never mistaken for live OT compromises.
          </span>
        </div>
        {status?.calibration_mode && (
          <span className="font-mono text-[11px] text-[#FFEBB9]">
            Note: Engine is currently calibrating — alerts will fire once monitoring is active.
          </span>
        )}
      </div>

      {isCalibrating && (
        <div className="flex items-center gap-2 rounded-xl border border-[#EAB308]/40 bg-[#EAB308]/10 px-4 py-2.5 text-xs text-[#FFEBB9]">
          <Lock className="h-4 w-4 shrink-0 text-[#EAB308]" />
          <span>
            <strong>Locked during calibration ({status?.total_scores ?? 0}/{status?.auto_calibration_target ?? 180} windows):</strong>{" "}
            Injecting simulated attacks before baseline calibration finishes would contaminate normal training statistics. Wait for calibration to complete or apply a threshold in Engine Settings.
          </span>
        </div>
      )}

      {!isAdmin && (
        <div className="flex items-center gap-2 rounded-xl border border-[#F96246]/35 bg-[#F96246]/10 px-4 py-2.5 text-xs text-[#FFEBB9]">
          <Lock className="h-4 w-4 shrink-0 text-[#F96246]" />
          <span>
            <strong>Admin role required:</strong> Analyst sessions cannot inject simulated attacks. Switch to{" "}
            <strong>Admin</strong> in the Demo Role toggle (top-right) to run drills.
          </span>
        </div>
      )}

      {msg && (
        <div className="rounded-xl border border-[#F96246]/40 bg-[#F96246]/12 px-4 py-2.5 text-xs text-[#FFEBB9]">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className={`siem-card space-y-4 p-5 lg:col-span-6 ${!isAdmin || isCalibrating ? "opacity-70" : ""}`}>
          <div className="flex items-center justify-between">
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">OT/ICS Attack Drill Launcher</h3>
            <span className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/5 px-2.5 py-0.5 text-[10px] font-medium text-[#C5CBD8]">
              {!isAdmin ? (
                <>
                  <Lock className="h-3 w-3 text-[#F96246]" /> Admin Only
                </>
              ) : isCalibrating ? (
                <>
                  <Lock className="h-3 w-3 text-[#EAB308]" /> Locked · Calibrating
                </>
              ) : (
                "Ready"
              )}
            </span>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs text-[#A3ABBD]">Attack Scenario (MITRE ATT&amp;CK for ICS)</label>
            <select
              disabled={!canTrigger}
              value={attackType}
              onChange={(e) => setAttackType(e.target.value)}
              className="w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2.5 text-sm text-[#F4F6FA] focus:border-[#38BDF8] focus:outline-none disabled:cursor-not-allowed"
            >
              {(status?.attack_scenarios ?? ["Modbus Write Command Anomaly"]).map((sc) => (
                <option key={sc} value={sc}>
                  {sc}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs text-[#A3ABBD]">
                Attack Severity:{" "}
                <span className="font-mono text-[#FFEBB9]">
                  {severity.toFixed(2)} · {severityLabel}
                </span>
              </label>
              <input
                disabled={!canTrigger}
                type="range"
                min={0.1}
                max={1.5}
                step={0.05}
                value={severity}
                onChange={(e) => setSeverity(Number(e.target.value))}
                className="mt-2 w-full accent-[#38BDF8] disabled:cursor-not-allowed"
              />
              <div className="mt-1 flex justify-between font-mono text-[10px] text-[#9AA2B5]">
                <span>0.10 Min</span>
                <span>1.00 Full</span>
                <span>1.50 Max</span>
              </div>
            </div>

            <div>
              <label className="block text-xs text-[#A3ABBD]">Duration (telemetry windows / min)</label>
              <input
                disabled={!canTrigger}
                type="number"
                min={1}
                max={5}
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value))}
                className="mt-1.5 w-full rounded-lg border border-white/12 bg-[#0A0C12] p-2 text-sm text-[#F4F6FA] disabled:cursor-not-allowed"
              />
            </div>
          </div>

          <button
            disabled={!canTrigger}
            onClick={handleTrigger}
            className="inline-flex items-center gap-2 rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-semibold text-[#090B11] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" />
            {busy
              ? "Injecting Drill..."
              : isCalibrating
                ? "Locked Until Calibration Finishes"
                : "Trigger Simulated Attack"}
          </button>
        </div>

        <div className="siem-card flex flex-col justify-between p-5 lg:col-span-6">
          <div>
            <h3 className="text-[15px] font-medium text-[#F4F6FA]">
              Recent Simulated Drill Incidents ({simulatedIncidents.length})
            </h3>
            <p className="mt-0.5 text-xs text-[#A3ABBD]">
              Incidents created from manual red-team drills appear here and with a purple SIMULATED tag in the main queue.
            </p>

            {simulatedIncidents.length === 0 ? (
              <p className="mt-6 text-xs text-[#A3ABBD]">
                No tagged simulated drill incidents in the current window. Note: drills triggered prior to the{" "}
                <code>is_simulated</code> tagging schema appear in Engine Settings → Immutable Audit Trail under{" "}
                <code>SIMULATE_ATTACK</code>.
              </p>
            ) : (
              <div className="mt-3 space-y-2">
                {simulatedIncidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => onInspectIncident(inc.id)}
                    className="flex w-full items-center justify-between gap-3 rounded-xl border border-[#A855F7]/25 bg-[#0D1017] px-3.5 py-2.5 text-left transition hover:border-[#A855F7]/60"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeClass(inc.severity)}`}
                        >
                          {inc.severity}
                        </span>
                        <span className="truncate text-xs font-medium text-[#F4F6FA]">
                          #{inc.id} {inc.attack_type}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-[#A3ABBD]">
                        {inc.affected_device_name || "Unknown"} · {formatHits(inc.hit_count)} ·{" "}
                        {formatStatusLabel(inc.status)} · {formatRelativeTime(inc.last_seen)}
                      </div>
                    </div>
                    <ArrowUpRight className="h-4 w-4 shrink-0 text-[#C084FC]" />
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
