import { ArrowRight, Check, Copy, FlaskConical, GitBranch, MessageSquarePlus, ShieldCheck } from "lucide-react";
import type { RefObject } from "react";

import { severityBadgeClass } from "../../api/client";
import type { DeviceRecord, IncidentRecord, IncidentStatus, ModelName } from "../../api/types";
import {
  formatDuration,
  formatHits,
  formatRelativeTime,
  formatShortTime,
  formatStatusLabel,
  formatTimestamp,
} from "../../utils/format";
import {
  actionPriorityBadgeClass,
  computeActionPriority,
  formatZoneShort,
  getRecommendedActions,
} from "../../utils/otGlossary";
import { XaiPanel } from "../XaiPanel";
import { DETECTION_SOURCE_BADGES } from "./incidentUtils";

interface Props {
  incident: IncidentRecord | null;
  device?: DeviceRecord;
  activeModel: ModelName;
  relatedAssetIncidents: IncidentRecord[];
  notes: string;
  showNoteBox: boolean;
  noteInputRef: RefObject<HTMLTextAreaElement>;
  suppressOnFp: boolean;
  busy: boolean;
  copied: boolean;
  feedback: string;
  completedPlaybookSteps: number[];
  onSelectIncident: (id: number) => void;
  onTriage: (status: IncidentStatus) => void;
  onSaveNote: () => void;
  onNotesChange: (value: string) => void;
  onToggleNoteBox: () => void;
  onToggleSuppressOnFp: (checked: boolean) => void;
  onCopyCef: () => void;
  onTogglePlaybookStep: (incidentId: number, idx: number) => void;
  onAppendPlaybookToNote: (steps: string[]) => void;
}

export function IncidentDetailPanel({
  incident,
  device,
  activeModel,
  relatedAssetIncidents,
  notes,
  showNoteBox,
  noteInputRef,
  suppressOnFp,
  busy,
  copied,
  feedback,
  completedPlaybookSteps,
  onSelectIncident,
  onTriage,
  onSaveNote,
  onNotesChange,
  onToggleNoteBox,
  onToggleSuppressOnFp,
  onCopyCef,
  onTogglePlaybookStep,
  onAppendPlaybookToNote,
}: Props) {
  if (!incident) {
    return (
      <div className="flex h-64 items-center justify-center text-sm text-[#A3ABBD]">
        Select an incident to inspect XAI attribution and perform SOC triage.
      </div>
    );
  }

  const priority = computeActionPriority(
    incident.severity,
    device?.criticality ?? "medium",
    device?.critical_cve_count ?? 0
  );
  const advisories = device?.advisories ?? [];
  const detectionSource = incident.detection_source ?? incident.xai.detection_source ?? "ML";
  const sourceBadge = DETECTION_SOURCE_BADGES[detectionSource] ?? DETECTION_SOURCE_BADGES.ML;
  const playbookSteps = getRecommendedActions(incident.mitre_id, incident.xai.mitre?.recommended_actions);

  return (
    <div className="space-y-4">
      <div className="border-b border-white/8 pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold tracking-wide ${actionPriorityBadgeClass(priority)}`}
          >
            {priority}
          </span>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${severityBadgeClass(incident.severity)}`}
          >
            {incident.severity}
          </span>
          <span className="rounded-md border border-white/12 bg-white/5 px-2 py-0.5 font-mono text-xs text-[#E4E8F0]">
            {formatStatusLabel(incident.status)}
          </span>
          <span className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${sourceBadge.cls}`}>
            {sourceBadge.text}
          </span>
          {incident.is_simulated && (
            <span className="inline-flex items-center gap-1 rounded-full border border-[#A855F7]/50 bg-[#A855F7]/15 px-2.5 py-0.5 text-xs font-semibold text-[#E9D5FF]">
              <FlaskConical className="h-3 w-3" />
              SIMULATED DRILL
            </span>
          )}
          {incident.model.toLowerCase() !== activeModel.toLowerCase() && (
            <span className="rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/12 px-2 py-0.5 font-mono text-[11px] text-[#E0F2FE]">
              Historical · {incident.model.toUpperCase()} (Active: {activeModel.toUpperCase()})
            </span>
          )}
          <span className="font-mono text-xs text-[#FFEBB9]">
            MITRE {incident.mitre_id} · {incident.mitre_name} ({incident.mitre_tactic})
          </span>
        </div>

        <h3 className="mt-2 text-lg font-semibold text-[#F4F6FA]">
          #{incident.id} · {incident.attack_type}
        </h3>

        <p className="mt-1 text-xs text-[#A3ABBD]">
          Asset: <span className="font-medium text-[#F4F6FA]">{incident.affected_device_name || "Unknown"}</span>
          {device ? <span className="ml-1 font-mono text-[#FFEBB9]">({device.ip_address})</span> : null}
          {" · "}Zone: <span className="text-[#E4E8F0]">{formatZoneShort(incident.affected_zone)}</span>
          {" · "}Model: <span className="font-mono text-[#E4E8F0]">{incident.model.toUpperCase()}</span>
          {" · "}
          {formatHits(incident.hit_count, "correlated hit")}
        </p>

        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-white/8 bg-[#0C0E15] px-3 py-1.5 font-mono text-[11px] text-[#A3ABBD]">
          <span>
            First seen: <span className="text-[#E4E8F0]">{formatTimestamp(incident.first_seen)}</span>
          </span>
          <span>
            Last seen: <span className="text-[#E4E8F0]">{formatTimestamp(incident.last_seen)}</span> (
            {formatRelativeTime(incident.last_seen)})
          </span>
          <span>
            Duration:{" "}
            <span className="text-[#FFEBB9]">{formatDuration(incident.first_seen, incident.last_seen)}</span>
          </span>
        </div>

        {advisories.length > 0 && device && (
          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#F96246]/35 bg-[#F96246]/10 px-3 py-2 text-xs text-[#FFEBB9]">
            <div>
              <span className="font-semibold text-[#F4F6FA]">
                Unpatched Firmware ({device.vendor} {device.firmware_version}):
              </span>{" "}
              <span className="font-mono text-[#FFD6DE]">
                {advisories[0].cve_id} ({advisories[0].advisory_id} · CVSS {advisories[0].cvss.toFixed(1)})
              </span>{" "}
              — {advisories[0].title}
            </div>
            <span className="shrink-0 font-mono text-[11px] text-[#86EFAC]">
              Fix: {advisories[0].fixed_in}
              {advisories.length > 1 ? ` (+${advisories.length - 1} more)` : ""}
            </span>
          </div>
        )}

        <div className="mt-3.5 space-y-2.5 rounded-xl border border-white/10 bg-[#0D1018] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <button
                disabled={busy}
                onClick={() => onTriage("INVESTIGATING")}
                className="rounded-lg bg-[#38BDF8] px-3.5 py-1.5 text-xs font-semibold text-[#090B11] transition hover:brightness-110 disabled:opacity-45"
              >
                Investigate
              </button>
              <button
                disabled={busy}
                onClick={() => onTriage("RESOLVED")}
                className="rounded-lg border border-[#22C55E]/45 bg-[#22C55E]/14 px-3 py-1.5 text-xs font-semibold text-[#D8F5E3] transition hover:bg-[#22C55E]/25 disabled:opacity-45"
              >
                Resolve
              </button>
              <button
                disabled={busy}
                onClick={() => onTriage("FALSE_POSITIVE")}
                className="rounded-lg border border-white/15 bg-white/6 px-3 py-1.5 text-xs font-semibold text-[#E4E8F0] transition hover:border-white/30 hover:bg-white/12 disabled:opacity-45"
              >
                False Positive
              </button>
              <button
                type="button"
                onClick={onToggleNoteBox}
                className="inline-flex items-center gap-1 rounded-lg border border-white/12 px-2.5 py-1.5 text-xs font-medium text-[#C5CBD8] transition hover:border-[#FFEBB9]/40 hover:text-[#F4F6FA]"
              >
                <MessageSquarePlus className="h-3.5 w-3.5" />
                {showNoteBox ? "Hide Note" : "Add Note"}
              </button>
            </div>

            <button
              onClick={onCopyCef}
              className="inline-flex items-center gap-1 rounded-lg border border-white/12 px-2.5 py-1.5 text-xs text-[#D6DBE6] hover:border-[#F96246]"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-[#FFEBB9]" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "CEF Copied" : "Copy CEF"}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#A3ABBD]">
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={suppressOnFp}
                onChange={(e) => onToggleSuppressOnFp(e.target.checked)}
                className="accent-[#38BDF8]"
              />
              Opt-in: auto-suppress similar alerts for 60m when marked False Positive
            </label>
            {feedback && <span className="font-medium text-[#FFEBB9]">{feedback}</span>}
          </div>

          {showNoteBox && (
            <div className="flex flex-col gap-2 pt-1 sm:flex-row">
              <textarea
                ref={noteInputRef}
                value={notes}
                onChange={(e) => onNotesChange(e.target.value)}
                rows={2}
                placeholder="Add analyst investigation note (logged to immutable audit trail)..."
                className="flex-1 rounded-lg border border-white/12 bg-[#090B11] p-2 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
              />
              <button
                disabled={busy}
                onClick={onSaveNote}
                className="shrink-0 self-end rounded-lg border border-white/15 bg-white/8 px-3 py-1.5 text-xs font-semibold text-[#F4F6FA] hover:border-[#FFEBB9]/50 disabled:opacity-45"
              >
                Save Note
              </button>
            </div>
          )}
        </div>
      </div>

      {relatedAssetIncidents.length > 1 && (
        <div className="siem-card-soft p-3.5">
          <div className="mb-2 flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#FFEBB9]">
              <GitBranch className="h-3.5 w-3.5 text-[#F96246]" />
              Asset Timeline ({relatedAssetIncidents.length} incidents on {incident.affected_device_name})
            </span>
            <span className="text-[11px] text-[#9AA2B5]">Click any stage to jump</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {relatedAssetIncidents.slice(-6).map((item, idx) => (
              <span key={item.id} className="inline-flex items-center gap-1.5">
                {idx > 0 && <ArrowRight className="h-3 w-3 text-[#8E96AA]" />}
                <button
                  onClick={() => onSelectIncident(item.id)}
                  className={`rounded-lg border px-2 py-1 text-left text-[11px] transition ${
                    item.id === incident.id
                      ? "border-[#38BDF8] bg-[#38BDF8]/15 text-[#F4F6FA]"
                      : "border-white/10 bg-[#0A0C12] text-[#C5CBD8] hover:border-white/25"
                  }`}
                >
                  <span className="font-mono text-[#FFEBB9]">#{item.id}</span>{" "}
                  {item.attack_type.replace(" Activity", "").replace(" Anomaly", "")}{" "}
                  <span className="font-mono text-[10px] text-[#9AA2B5]">
                    ({formatShortTime(item.first_seen).replace(" UTC", "")})
                  </span>
                </button>
              </span>
            ))}
          </div>
        </div>
      )}

      <XaiPanel
        xai={incident.xai}
        peakScore={incident.peak_score}
        threshold={incident.threshold}
        incidentAttackType={incident.attack_type}
        incidentModel={incident.model}
        activeModel={activeModel}
        section="summary"
      />

      <div className="siem-card-soft p-4">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#D8F5E3]">
            <ShieldCheck className="h-4 w-4 text-[#22C55E]" />
            Recommended OT Response Playbook ({completedPlaybookSteps.length}/{playbookSteps.length})
          </h4>
          <div className="flex items-center gap-2">
            {completedPlaybookSteps.length > 0 && (
              <button
                type="button"
                onClick={() => onAppendPlaybookToNote(playbookSteps)}
                className="rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/12 px-2 py-0.5 text-[11px] font-medium text-[#E0F2FE] hover:bg-[#38BDF8]/20"
              >
                Log checked to note
              </button>
            )}
            <span className="font-mono text-[11px] text-[#FFEBB9]">
              {incident.mitre_id} · {incident.mitre_tactic}
            </span>
          </div>
        </div>
        <ol className="space-y-2 text-xs text-[#D6DBE6]">
          {playbookSteps.map((step, idx) => {
            const checked = completedPlaybookSteps.includes(idx);
            return (
              <li key={idx}>
                <label className="flex cursor-pointer items-start gap-2.5 rounded-lg px-2 py-1 transition hover:bg-white/[0.03]">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onTogglePlaybookStep(incident.id, idx)}
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[#22C55E]"
                  />
                  <span className={`leading-relaxed ${checked ? "text-[#8E96AA] line-through" : ""}`}>{step}</span>
                </label>
              </li>
            );
          })}
        </ol>
      </div>

      <details className="siem-card-soft p-4">
        <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-wider text-[#C5CBD8] hover:text-[#F4F6FA]">
          <span>Technical Evidence &amp; Telemetry Attribution</span>
          <span className="font-mono text-[11px] font-normal normal-case text-[#9AA2B5]">
            Score {incident.peak_score.toFixed(3)}
            {incident.threshold ? ` / ${incident.threshold.toFixed(3)}` : ""} · Top{" "}
            {incident.xai.top_features?.length ?? 0} channels · CEF
          </span>
        </summary>
        <div className="mt-4 space-y-4">
          {incident.xai.matched_rules && incident.xai.matched_rules.length > 0 && (
            <div className="rounded-lg border border-white/10 bg-[#0A0C12] p-3">
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#C5CBD8]">
                Matched Deterministic Rules &amp; Conduit Policies ({incident.xai.matched_rules.length})
              </div>
              <div className="space-y-1.5">
                {incident.xai.matched_rules.map((r, idx) => (
                  <div
                    key={`${r.rule_id}-${idx}`}
                    className="rounded border border-white/8 bg-[#0E111A] px-2.5 py-1.5 text-xs"
                  >
                    <span className="font-mono font-semibold text-[#FFEBB9]">{r.rule_id}</span>{" "}
                    <span className="font-medium text-[#F4F6FA]">{r.title}</span>
                    <div className="mt-0.5 font-mono text-[11px] text-[#A3ABBD]">{r.evidence}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
          <XaiPanel
            xai={incident.xai}
            peakScore={incident.peak_score}
            threshold={incident.threshold}
            incidentAttackType={incident.attack_type}
            incidentModel={incident.model}
            activeModel={activeModel}
            section="technical"
          />
          <div className="rounded-lg border border-white/8 bg-[#0A0C12] p-3">
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#A3ABBD]">
              Raw SIEM CEF Export Payload
            </div>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-[#FFEBB9]/90">
              {incident.cef || "No CEF payload"}
            </pre>
          </div>
        </div>
      </details>
    </div>
  );
}
