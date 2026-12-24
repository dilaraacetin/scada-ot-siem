import { ShieldAlert, X } from "lucide-react";

import { CLOSURE_PRESETS } from "./incidentUtils";

interface Props {
  open: boolean;
  count: number;
  reason: string;
  busy: boolean;
  onReasonChange: (value: string) => void;
  onClose: () => void;
  onConfirm: () => void;
}

export function BulkTriageModal({ open, count, reason, busy, onReasonChange, onClose, onConfirm }: Props) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <div className="siem-card w-full max-w-md space-y-4 p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-[#F96246]" />
            <h3 className="text-base font-semibold text-[#F4F6FA]">Confirm Bulk Resolution ({count})</h3>
          </div>
          <button onClick={onClose} className="rounded p-1 text-[#A3ABBD] hover:text-[#F4F6FA]">
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs text-[#C5CBD8]">
          You are about to mark <strong className="text-[#FFEBB9]">{count}</strong> selected incident
          {count === 1 ? "" : "s"} as <strong>Resolved</strong>. This action is recorded in the immutable audit trail
          (you can revert it immediately via Undo).
        </p>

        <div className="space-y-2">
          <label className="block text-xs font-medium text-[#E4E8F0]">
            Mandatory Closure Reason <span className="text-[#F9103A]">*</span>
          </label>
          <div className="flex flex-wrap gap-1.5">
            {CLOSURE_PRESETS.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => onReasonChange(preset)}
                className={`rounded-md border px-2 py-1 text-[11px] transition ${
                  reason === preset
                    ? "border-[#F96246] bg-[#F96246]/20 text-[#FFEBB9]"
                    : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:border-white/25 hover:text-[#F4F6FA]"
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
            placeholder="Enter justification for closing these incidents..."
            className="w-full rounded-lg border border-white/15 bg-[#0A0C12] p-2.5 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
          />
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button
            onClick={onClose}
            className="rounded-lg border border-white/12 px-3.5 py-1.5 text-xs font-medium text-[#D6DBE6] hover:bg-white/5"
          >
            Cancel
          </button>
          <button
            disabled={busy || !reason.trim()}
            onClick={onConfirm}
            className="rounded-lg bg-[#F9103A] px-4 py-1.5 text-xs font-semibold text-white transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Confirm Resolve ({count})
          </button>
        </div>
      </div>
    </div>
  );
}
