import { ArrowUpRight, BellOff, Server, ShieldCheck, X } from "lucide-react";

import { severityBadgeClass } from "../../api/client";
import type { DeviceRecord, SuppressionRule, SyslogRecord } from "../../api/types";
import { formatHits, formatRelativeTime, formatStatusLabel } from "../../utils/format";
import { formatZoneFull } from "../../utils/otGlossary";
import type { DeviceIncidentStats } from "./assetUtils";

interface Props {
  device: DeviceRecord;
  stats?: DeviceIncidentStats;
  syslog: SyslogRecord[];
  activeMute?: SuppressionRule;
  onClose: () => void;
  onInspectIncident: (id: number) => void;
  onMuteClick: (device: DeviceRecord) => void;
}

export function AssetDetailInspector({
  device,
  stats,
  syslog,
  activeMute,
  onClose,
  onInspectIncident,
  onMuteClick,
}: Props) {
  return (
    <div className="siem-card flex flex-col justify-between space-y-4 p-5 xl:col-span-4">
      <div className="space-y-4">
        <div className="flex items-start justify-between gap-2 border-b border-white/8 pb-3">
          <div className="flex items-start gap-2.5">
            <Server className="mt-0.5 h-4 w-4 shrink-0 text-[#E4E4E7]" />
            <div>
              <h4 className="text-sm font-semibold text-[#FAFAFA]">{device.name}</h4>
              <p className="font-mono text-xs text-[#E4E4E7]">{device.ip_address}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close asset detail"
            className="rounded p-1 text-[#A1A1AA] hover:text-[#FAFAFA]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2 text-xs">
          <div className="siem-card-soft p-2.5">
            <div className="text-[10px] uppercase text-[#A1A1AA]">IEC 62443 Zone</div>
            <div className="mt-0.5 font-medium text-[#FAFAFA]">{formatZoneFull(device.zone)}</div>
          </div>
          <div className="siem-card-soft p-2.5">
            <div className="text-[10px] uppercase text-[#A1A1AA]">Conduit / SL</div>
            <div className="mt-0.5 font-mono text-[#E4E4E7]">
              {device.conduit} · {device.security_level}
            </div>
          </div>
          <div className="siem-card-soft p-2.5">
            <div className="text-[10px] uppercase text-[#A1A1AA]">Open Incidents</div>
            <div className="mt-0.5 font-mono text-base font-semibold text-[#E4E4E7]">
              {stats?.openCount ?? 0}
            </div>
          </div>
          <div className="siem-card-soft p-2.5">
            <div className="text-[10px] uppercase text-[#A1A1AA]">Vendor / Firmware</div>
            <div className="mt-0.5 font-mono text-xs font-semibold text-[#FAFAFA]">
              {device.vendor || "Siemens"} · {device.firmware_version || "—"}
            </div>
          </div>
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
            <span>Firmware Advisories ({device.advisories?.length ?? 0})</span>
            {(device.advisories?.length ?? 0) === 0 && (
              <span className="inline-flex items-center gap-1 font-normal normal-case text-[#86EFAC]">
                <ShieldCheck className="h-3.5 w-3.5" /> Up to date
              </span>
            )}
          </div>
          {device.advisories && device.advisories.length > 0 ? (
            <div className="space-y-1.5">
              {device.advisories.map((adv) => (
                <div
                  key={adv.cve_id}
                  className="rounded-lg border border-white/15 bg-[#111114] p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[#FCA5A5]">
                      {adv.cve_id} · {adv.advisory_id}
                    </span>
                    <span
                      className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${severityBadgeClass(adv.severity)}`}
                    >
                      CVSS {adv.cvss.toFixed(1)}
                    </span>
                  </div>
                  <div className="mt-1 font-medium text-[#FAFAFA]">{adv.title}</div>
                  <div className="mt-0.5 text-[11px] text-[#A1A1AA]">{adv.summary}</div>
                  <div className="mt-1 font-mono text-[10px] text-[#86EFAC]">
                    Remediation: Upgrade firmware to {adv.fixed_in}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#A1A1AA]">
              No known unpatched ProductCERT/OT advisories for {device.firmware_version}.
            </p>
          )}
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
            <span>Recent Asset Incidents ({stats?.totalCount ?? 0})</span>
          </div>
          {stats && stats.incidents.length > 0 ? (
            <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
              {stats.incidents.slice(0, 6).map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => onInspectIncident(inc.id)}
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-white/8 bg-[#111114] px-3 py-2 text-left text-xs transition hover:border-white/25"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${severityBadgeClass(inc.severity)}`}
                      >
                        {inc.severity}
                      </span>
                      <span className="truncate font-medium text-[#FAFAFA]">
                        #{inc.id} {inc.attack_type}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#A1A1AA]">
                      {formatStatusLabel(inc.status)} · {formatHits(inc.hit_count)} ·{" "}
                      {formatRelativeTime(inc.last_seen)}
                    </div>
                  </div>
                  <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-[#A1A1AA]" />
                </button>
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#A1A1AA]">No anomalies or incidents recorded on this asset.</p>
          )}
        </div>

        <div>
          <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
            Asset Syslog ({syslog.length})
          </div>
          {syslog.length > 0 ? (
            <div className="max-h-36 space-y-1 overflow-y-auto text-[11px]">
              {syslog.map((s) => (
                <div key={s.id} className="rounded border border-white/6 bg-[#0C0C0F] px-2.5 py-1.5">
                  <span className="font-mono text-[#A1A1AA]">{s.timestamp.slice(11, 19)}</span>{" "}
                  <span className="font-semibold text-[#E4E4E7]">{s.severity}:</span>{" "}
                  <span className="text-[#D4D4D8]">{s.message}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#A1A1AA]">No recent Syslog entries for this asset.</p>
          )}
        </div>
      </div>

      <button
        onClick={() => onMuteClick(device)}
        className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/12 bg-white/5 px-3 py-2 text-xs font-medium text-[#E4E4E7] transition hover:border-white/25 hover:bg-white/10"
      >
        <BellOff className="h-3.5 w-3.5" />
        {activeMute
          ? `Remove Maintenance Mute (${activeMute.remaining_minutes}m left)`
          : "Schedule Maintenance Mute..."}
      </button>
    </div>
  );
}
