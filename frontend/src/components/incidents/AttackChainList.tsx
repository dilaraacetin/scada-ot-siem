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
              hasSelected ? "border-[#38BDF8]/60 bg-[#12151F]" : "border-white/8 bg-[#0D1017]"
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
                    <ChevronDown className="h-3.5 w-3.5 text-[#A3ABBD]" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 text-[#A3ABBD]" />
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
                    <span className="rounded-full border border-[#A855F7]/45 bg-[#A855F7]/15 px-1.5 py-0.5 text-[9px] font-semibold text-[#E9D5FF]">
                      SIM
                    </span>
                  )}
                </div>
                <div className="text-right font-mono text-[10px]">
                  <div className={isFutureTimestamp(group.lastSeen) ? "text-[#EAB308]" : "text-[#A3ABBD]"}>
                    {formatRelativeTime(group.lastSeen)}
                  </div>
                  <div className="text-[#8E96AA]">{formatDateTimeCompact(group.lastSeen)}</div>
                </div>
              </div>

              <div className="mt-1.5 flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-[#F4F6FA]">{group.deviceName}</span>
                <span className="shrink-0 font-mono text-[11px] text-[#FFEBB9]">
                  {group.incidents.length} alert{group.incidents.length === 1 ? "" : "s"} ·{" "}
                  {formatHits(group.totalHits)}
                </span>
              </div>

              <div className="mt-1 text-[11px] text-[#9AA2B5]">
                Zone: {formatZoneShort(group.zone)} · Span: {formatDuration(group.firstSeen, group.lastSeen)}
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-1">
                {uniqueChain.slice(0, 4).map((stage, idx) => (
                  <span key={stage.id} className="inline-flex items-center gap-1">
                    {idx > 0 && <ArrowRight className="h-3 w-3 text-[#8E96AA]" />}
                    <span className="rounded border border-white/10 bg-[#090B11] px-2 py-0.5 text-[10px] text-[#D6DBE6]">
                      {stage.attack_type.replace(" Activity", "").replace(" Anomaly", "")}{" "}
                      <span className="font-mono text-[#FFEBB9]">{stage.mitre_id}</span>
                    </span>
                  </span>
                ))}
                {uniqueChain.length > 4 && (
                  <span className="text-[10px] text-[#9AA2B5]">+{uniqueChain.length - 4} more</span>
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
                        ? "bg-[#38BDF8]/15 text-[#F4F6FA]"
                        : "text-[#C5CBD8] hover:bg-white/5"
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
                    <span className="shrink-0 font-mono text-[10px] text-[#9AA2B5]">
                      {formatDateTimeCompact(inc.last_seen)}
                    </span>
                  </button>
                ))}
                {group.chronologicalStages.length > 12 && (
                  <div className="px-2.5 py-1 text-[10px] text-[#9AA2B5]">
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
