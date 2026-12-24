import { Clock, FlaskConical } from "lucide-react";

import { severityBadgeClass } from "../../api/client";
import type { DeviceRecord, IncidentRecord } from "../../api/types";
import {
  formatDateTimeCompact,
  formatRelativeTime,
  formatStatusLabel,
  formatTimestamp,
  isFutureTimestamp,
} from "../../utils/format";
import { actionPriorityBadgeClass, computeActionPriority, formatZoneShort } from "../../utils/otGlossary";

interface Props {
  incidents: IncidentRecord[];
  deviceById: Map<number, DeviceRecord>;
  selectedIncidentId: number | null;
  checkedIds: Set<number>;
  showStatusTag: boolean;
  onSelectIncident: (id: number) => void;
  onToggleCheck: (id: number) => void;
}

export function IndividualIncidentList({
  incidents,
  deviceById,
  selectedIncidentId,
  checkedIds,
  showStatusTag,
  onSelectIncident,
  onToggleCheck,
}: Props) {
  return (
    <div className="max-h-[680px] space-y-2 overflow-y-auto pr-1">
      {incidents.map((inc) => {
        const canSelect = inc.status === "OPEN" || inc.status === "INVESTIGATING";
        const isChecked = checkedIds.has(inc.id);
        const dev = inc.affected_device_id ? deviceById.get(inc.affected_device_id) : undefined;
        const incPriority = computeActionPriority(
          inc.severity,
          dev?.criticality ?? "medium",
          dev?.critical_cve_count ?? 0
        );
        return (
          <div
            key={inc.id}
            onClick={() => onSelectIncident(inc.id)}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelectIncident(inc.id);
              }
            }}
            className={`w-full cursor-pointer rounded-xl border p-3.5 text-left transition ${
              selectedIncidentId === inc.id
                ? "border-[#38BDF8]/65 bg-gradient-to-r from-[#38BDF8]/12 to-[#13161F]"
                : "border-white/8 bg-[#0D1017] hover:border-white/20"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {canSelect && (
                  <input
                    type="checkbox"
                    checked={isChecked}
                    aria-label={`Select incident #${inc.id}`}
                    onClick={(e) => e.stopPropagation()}
                    onChange={() => onToggleCheck(inc.id)}
                    className="h-3.5 w-3.5 accent-[#38BDF8]"
                  />
                )}
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold tracking-wide ${actionPriorityBadgeClass(incPriority)}`}
                >
                  {incPriority}
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeClass(inc.severity)}`}
                >
                  {inc.severity}
                </span>
                {inc.is_simulated && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[#A855F7]/45 bg-[#A855F7]/15 px-2 py-0.5 text-[10px] font-semibold text-[#E9D5FF]">
                    <FlaskConical className="h-2.5 w-2.5" />
                    SIMULATED
                  </span>
                )}
              </div>
              <div
                title={`Last seen: ${formatTimestamp(inc.last_seen)}`}
                className="shrink-0 text-right font-mono text-[10px]"
              >
                <div
                  className={`inline-flex items-center gap-1 ${
                    isFutureTimestamp(inc.last_seen) ? "text-[#EAB308]" : "text-[#A3ABBD]"
                  }`}
                >
                  <Clock className="h-3 w-3" />
                  {formatRelativeTime(inc.last_seen)}
                </div>
                <div className="text-[#8E96AA]">{formatDateTimeCompact(inc.last_seen)}</div>
              </div>
            </div>
            <div className="mt-1.5 flex items-baseline justify-between gap-2">
              <span className="text-sm font-medium text-[#F4F6FA]">{inc.attack_type}</span>
              {showStatusTag && (
                <span className="shrink-0 font-mono text-[11px] text-[#9AA2B5]">
                  {formatStatusLabel(inc.status)}
                </span>
              )}
            </div>
            <div className="mt-1 text-xs text-[#A3ABBD]">
              {inc.affected_device_name || "Unknown"} · {formatZoneShort(inc.affected_zone)}
            </div>
          </div>
        );
      })}
    </div>
  );
}
