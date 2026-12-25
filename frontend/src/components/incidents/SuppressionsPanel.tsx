import { Trash2 } from "lucide-react";

import type { SuppressionRule } from "../../api/types";

interface Props {
  suppressions: SuppressionRule[];
  busy: boolean;
  onRevoke: (ruleId: number) => void;
}

export function SuppressionsPanel({ suppressions, busy, onRevoke }: Props) {
  return (
    <div className="siem-card p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-[14px] font-semibold text-[#FAFAFA]">
            Active False-Positive Suppression &amp; Maintenance Mute Rules ({suppressions.length})
          </h2>
          <p className="mt-0.5 text-xs text-[#71717A]">
            Timed rules created from False Positive triage or OT Infrastructure maintenance mutes. Matching anomalies
            continue scoring transparently without paging operators.
          </p>
        </div>
      </div>

      {suppressions.length === 0 ? (
        <div className="rounded-lg border border-white/[0.06] bg-[#09090B] px-4 py-8 text-center text-xs text-[#7D869B]">
          No active suppression or maintenance rules. Mark an incident as False Positive (with opt-in suppression) or
          mute a zone/device in OT Infrastructure to create one.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.08] text-[#7D869B]">
              <tr>
                <th className="py-2.5 pr-4 font-medium">Rule Type</th>
                <th className="py-2.5 pr-4 font-medium">Scope</th>
                <th className="py-2.5 pr-4 font-medium">Justification</th>
                <th className="py-2.5 pr-4 font-medium">Created By</th>
                <th className="py-2.5 pr-4 text-right font-medium">Remaining</th>
                <th className="py-2.5 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {suppressions.map((r) => (
                <tr key={r.id} className="hover:bg-white/[0.02]">
                  <td className="py-3 pr-4">
                    <span className="rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] text-[#E4E4E7]">
                      {r.rule_type}
                    </span>
                  </td>
                  <td className="py-3 pr-4 text-[#E4E4E7]">
                    {r.zone || (r.device_id ? `Device #${r.device_id}` : "Global")}
                    {r.feature ? ` · ${r.feature}` : ""}
                    {r.attack_type ? ` (${r.attack_type})` : ""}
                  </td>
                  <td className="py-3 pr-4 text-[#A1A1AA]">{r.reason}</td>
                  <td className="py-3 pr-4 font-mono text-[#71717A]">{r.created_by}</td>
                  <td className="py-3 pr-4 text-right font-mono tabular-nums text-[#E4E4E7]">
                    {r.remaining_minutes}m
                  </td>
                  <td className="py-3 text-right">
                    <button
                      disabled={busy}
                      onClick={() => onRevoke(r.id)}
                      className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2.5 py-1 text-[11px] text-[#D4D4D8] transition hover:border-[#EF4444]/50 hover:text-[#EF4444] disabled:opacity-40"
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
  );
}
