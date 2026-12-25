import { Clock, ShieldAlert, X } from "lucide-react";

import { MUTE_DURATIONS, MUTE_REASON_PRESETS, type MuteTarget } from "./assetUtils";

interface Props {
  target: MuteTarget | null;
  minutes: number;
  reason: string;
  busy: boolean;
  onMinutesChange: (mins: number) => void;
  onReasonChange: (reason: string) => void;
  onClose: () => void;
  onConfirm: () => void;
}

export function MaintenanceMuteModal({
  target,
  minutes,
  reason,
  busy,
  onMinutesChange,
  onReasonChange,
  onClose,
  onConfirm,
}: Props) {
  if (!target) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <div className="siem-card w-full max-w-md space-y-4 p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-[#E4E4E7]" />
            <h3 className="text-base font-semibold text-[#FAFAFA]">Confirm Maintenance Mute</h3>
          </div>
          <button onClick={onClose} className="rounded p-1 text-[#A1A1AA] hover:text-[#FAFAFA]">
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs text-[#D4D4D8]">
          Suppress new anomaly alerts for <strong className="text-[#E4E4E7]">{target.label}</strong> during authorized
          maintenance. Anomaly scores will continue recording transparently with a suppression tag.
        </p>

        <div className="space-y-2">
          <label className="flex items-center gap-1.5 text-xs font-medium text-[#E4E4E7]">
            <Clock className="h-3.5 w-3.5 text-[#A1A1AA]" />
            Mute Duration (minutes)
          </label>
          <div className="flex flex-wrap gap-1.5">
            {MUTE_DURATIONS.map((mins) => (
              <button
                key={mins}
                type="button"
                onClick={() => onMinutesChange(mins)}
                className={`rounded-md border px-2.5 py-1 font-mono text-xs transition ${
                  minutes === mins
                    ? "border-white/30 bg-white/[0.12] text-[#FAFAFA]"
                    : "border-white/10 bg-[#111114] text-[#A1A1AA] hover:border-white/25"
                }`}
              >
                {mins >= 60 ? `${mins / 60}h` : `${mins}m`}
              </button>
            ))}
            <input
              type="number"
              min={1}
              max={1440}
              value={minutes}
              onChange={(e) => onMinutesChange(Number(e.target.value))}
              aria-label="Custom duration minutes"
              className="w-20 rounded-md border border-white/12 bg-[#09090B] px-2 py-1 font-mono text-xs text-[#FAFAFA]"
            />
          </div>
        </div>

        <div className="space-y-2">
          <label className="block text-xs font-medium text-[#E4E4E7]">
            Maintenance Reason / Change Ticket <span className="text-[#EF4444]">*</span>
          </label>
          <div className="flex flex-wrap gap-1.5">
            {MUTE_REASON_PRESETS.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => onReasonChange(preset)}
                className={`rounded-md border px-2 py-1 text-[11px] transition ${
                  reason === preset
                    ? "border-white/30 bg-white/[0.12] text-[#FAFAFA]"
                    : "border-white/10 bg-[#111114] text-[#A1A1AA] hover:border-white/25 hover:text-[#FAFAFA]"
                }`}
              >
                {preset}
              </button>
            ))}
          </div>
          <textarea
            value={reason}
            onChange={(e) => onReasonChange(e.target.value)}
            rows={2}
            placeholder="Enter maintenance justification (logged to audit trail)..."
            className="w-full rounded-lg border border-white/15 bg-[#09090B] p-2.5 text-xs text-[#FAFAFA] placeholder-[#71717A] focus:border-white/30 focus:outline-none"
          />
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button
            onClick={onClose}
            className="rounded-lg border border-white/12 px-3.5 py-1.5 text-xs font-medium text-[#D4D4D8] hover:bg-white/5"
          >
            Cancel
          </button>
          <button
            disabled={busy || !reason.trim()}
            onClick={onConfirm}
            className="rounded-lg bg-[#FAFAFA] px-4 py-1.5 text-xs font-semibold text-[#09090B] transition hover:bg-[#E4E4E7] disabled:cursor-not-allowed disabled:opacity-40"
          >
            Confirm Mute ({minutes}m)
          </button>
        </div>
      </div>
    </div>
  );
}
