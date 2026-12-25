import { ArrowRight, ChevronDown, ChevronRight } from "lucide-react";

import { severityBadgeClass } from "../../api/client";
import {
  formatDateTimeCompact,
  formatDuration,
  formatHits,
  formatRelativeTime,
  isFutureTimestamp,
} from "../../utils/format";
import { actionPriorityBadgeClass, formatZoneShort } from "../../utils/otGlossary";
import { type AssetCaseGroup, getUniqueKillChainStages } from "./incidentUtils";

interface Props {
  groups: AssetCaseGroup[];
  selectedIncidentId: number | null;
  expandedChainKey: string | null;
  onToggleExpand: (key: string | null) => void;
  onSelectIncident: (id: number) => void;
}

export function AttackChainList({
  groups,
  selectedIncidentId,
  expandedChainKey,
  onToggleExpand,
  onSelectIncident,
}: Props) {
  return (
    <div className="max-h-[680px] space-y-2.5 overflow-y-auto pr-1">
      {groups.map((group) => {
        const hasSelected = group.incidents.some((i) => i.id === selectedIncidentId);
        const isExpanded = expandedChainKey === group.key || hasSelected;
        const uniqueChain = getUniqueKillChainStages(group.chronologicalStages);

        return (
          <div
            key={group.key}
            className={`rounded-xl border transition ${
              hasSelected ? "border-white/30 bg-[#16161A]" : "border-white/8 bg-[#111114]"
            }`}
          >
            <button
              onClick={() => {
                onToggleExpand(expandedChainKey === group.key ? null : group.key);
                onSelectIncident(group.incidents[0].id);
              }}
              className="w-full p-3.5 text-left"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {isExpanded ? (
                    <ChevronDown className="h-3.5 w-3.5 text-[#A1A1AA]" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-[#A1A1AA]" />
                  )}
                  <span
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold tracking-wide ${actionPriorityBadgeClass(group.priority)}`}
                  >
                    {group.priority}
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeClass(group.highestSeverity)}`}
                  >
                    {group.highestSeverity}
                  </span>
                  {group.hasSimulated && (
                    <span className="rounded-full border border-white/20 bg-white/[0.07] px-1.5 py-0.5 text-[9px] font-semibold text-[#E4E4E7]">
                      SIM
                    </span>
                  )}
                </div>
                <div className="text-right font-mono text-[10px]">
                  <div className={isFutureTimestamp(group.lastSeen) ? "text-[#EAB308]" : "text-[#A1A1AA]"}>
                    {formatRelativeTime(group.lastSeen)}
                  </div>
                  <div className="text-[#71717A]">{formatDateTimeCompact(group.lastSeen)}</div>
                </div>
              </div>

              <div className="mt-1.5 flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-[#FAFAFA]">{group.deviceName}</span>
                <span className="shrink-0 font-mono text-[11px] text-[#E4E4E7]">
                  {group.incidents.length} alert{group.incidents.length === 1 ? "" : "s"} ·{" "}
                  {formatHits(group.totalHits)}
                </span>
              </div>

              <div className="mt-1 text-[11px] text-[#A1A1AA]">
                Zone: {formatZoneShort(group.zone)} · Span: {formatDuration(group.firstSeen, group.lastSeen)}
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-1">
                {uniqueChain.slice(0, 4).map((stage, idx) => (
                  <span key={stage.id} className="inline-flex items-center gap-1">
                    {idx > 0 && <ArrowRight className="h-3 w-3 text-[#71717A]" />}
                    <span className="rounded border border-white/10 bg-[#09090B] px-2 py-0.5 text-[10px] text-[#D4D4D8]">
                      {stage.attack_type.replace(" Activity", "").replace(" Anomaly", "")}{" "}
                      <span className="font-mono text-[#E4E4E7]">{stage.mitre_id}</span>
                    </span>
                  </span>
                ))}
                {uniqueChain.length > 4 && (
                  <span className="text-[10px] text-[#A1A1AA]">+{uniqueChain.length - 4} more</span>
                )}
              </div>
            </button>

            {isExpanded && (
              <div className="space-y-1 border-t border-white/8 px-3 py-2">
                {group.chronologicalStages.slice(0, 12).map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => onSelectIncident(inc.id)}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition ${
                      selectedIncidentId === inc.id
                        ? "bg-white/[0.09] text-[#FAFAFA]"
                        : "text-[#D4D4D8] hover:bg-white/5"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${severityBadgeClass(inc.severity)}`}
                      >
                        {inc.severity}
                      </span>
                      <span className="truncate">
                        #{inc.id} {inc.attack_type}
                      </span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-[#A1A1AA]">
                      {formatDateTimeCompact(inc.last_seen)}
                    </span>
                  </button>
                ))}
                {group.chronologicalStages.length > 12 && (
                  <div className="px-2.5 py-1 text-[10px] text-[#A1A1AA]">
                    Showing 12 of {group.chronologicalStages.length} correlated incidents on this asset.
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
