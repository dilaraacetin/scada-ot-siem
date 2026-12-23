import { ArrowUpRight, BellOff, Clock, Search, Server, ShieldAlert, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { SiemApiClient, severityBadgeClass } from "../api/client";
import type {
  DeviceRecord,
  IncidentRecord,
  Severity,
  SuppressionRule,
  SyslogRecord,
} from "../api/types";
import { InfoTip } from "../components/InfoTip";
import { formatHits, formatRelativeTime, formatStatusLabel, parseUtcIso } from "../utils/format";
import { formatZoneFull, formatZoneShort } from "../utils/otGlossary";

interface Props {
  client: SiemApiClient;
  devices: DeviceRecord[];
  incidents: IncidentRecord[];
  syslog: SyslogRecord[];
  suppressions: SuppressionRule[];
  calibrationMode?: boolean;
  initialZoneFilter?: string;
  onInspectIncident: (id: number) => void;
  onRefresh: () => Promise<void>;
}

interface MuteTarget {
  ruleType: "maintenance_zone" | "maintenance_device";
  label: string;
  zone: string;
  deviceId?: number;
}

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const MUTE_DURATIONS = [15, 30, 60, 240, 480];
const MUTE_REASON_PRESETS = [
  "Planned PLC firmware / logic update",
  "Switch or cabling maintenance",
  "Sensor calibration window",
  "Authorized OT commissioning test",
];

export function AssetsPage({
  client,
  devices,
  incidents,
  syslog,
  suppressions,
  calibrationMode = false,
  initialZoneFilter = "ALL",
  onInspectIncident,
  onRefresh,
}: Props) {
  const [zoneFilter, setZoneFilter] = useState<string>(initialZoneFilter);
  const [search, setSearch] = useState<string>("");
  const [muteMsg, setMuteMsg] = useState<string>("");
  const [selectedDeviceId, setSelectedDeviceId] = useState<number | null>(null);

  // Mute confirmation modal state
  const [muteTarget, setMuteTarget] = useState<MuteTarget | null>(null);
  const [muteMinutes, setMuteMinutes] = useState<number>(60);
  const [muteReason, setMuteReason] = useState<string>("");
  const [muteBusy, setMuteBusy] = useState<boolean>(false);

  useEffect(() => {
    setZoneFilter(initialZoneFilter);
  }, [initialZoneFilter]);

  const zones = useMemo(() => Array.from(new Set(devices.map((d) => d.zone))), [devices]);

  // Compute open incident counts, highest active risk, and latest incident time per device
  const deviceStats = useMemo(() => {
    const map = new Map<
      number,
      {
        openCount: number;
        totalCount: number;
        highestSeverity: Severity | null;
        lastAlertAt: string | null;
        incidents: IncidentRecord[];
      }
    >();

    for (const inc of incidents) {
      if (inc.affected_device_id === null) continue;
      const cur = map.get(inc.affected_device_id) ?? {
        openCount: 0,
        totalCount: 0,
        highestSeverity: null,
        lastAlertAt: null,
        incidents: [],
      };
      cur.totalCount += 1;
      cur.incidents.push(inc);
      if (inc.status === "OPEN" || inc.status === "INVESTIGATING") {
        cur.openCount += 1;
        if (
          cur.highestSeverity === null ||
          (SEVERITY_RANK[inc.severity] ?? 0) > (SEVERITY_RANK[cur.highestSeverity] ?? 0)
        ) {
          cur.highestSeverity = inc.severity;
        }
      }
      if (
        !cur.lastAlertAt ||
        (parseUtcIso(inc.last_seen)?.getTime() ?? 0) > (parseUtcIso(cur.lastAlertAt)?.getTime() ?? 0)
      ) {
        cur.lastAlertAt = inc.last_seen;
      }
      map.set(inc.affected_device_id, cur);
    }
    return map;
  }, [incidents]);

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    return devices.filter((d) => {
      if (zoneFilter !== "ALL" && d.zone !== zoneFilter) return false;
      if (!q) return true;
      const zShort = formatZoneShort(d.zone);
      return `${d.name} ${d.ip_address} ${d.device_type} ${d.zone} ${zShort} ${d.conduit}`
        .toLowerCase()
        .includes(q);
    });
  }, [devices, zoneFilter, search]);

  const mutedZoneMap = useMemo(() => {
    const map = new Map<string, SuppressionRule>();
    for (const r of suppressions) {
      if (r.rule_type === "maintenance_zone" && r.zone) map.set(r.zone, r);
    }
    return map;
  }, [suppressions]);

  const mutedDeviceMap = useMemo(() => {
    const map = new Map<number, SuppressionRule>();
    for (const r of suppressions) {
      if (r.rule_type === "maintenance_device" && r.device_id !== null) map.set(r.device_id, r);
    }
    return map;
  }, [suppressions]);

  const selectedDevice = devices.find((d) => d.id === selectedDeviceId) ?? null;
  const selectedDeviceStats = selectedDevice ? deviceStats.get(selectedDevice.id) : undefined;
  const selectedDeviceSyslog = useMemo(
    () =>
      selectedDevice
        ? syslog.filter((s) => s.device_id === selectedDevice.id || s.source_ip === selectedDevice.ip_address).slice(0, 8)
        : [],
    [syslog, selectedDevice]
  );

  function openZoneMuteFlow(zone: string) {
    const active = mutedZoneMap.get(zone);
    if (active) {
      void unmuteRule(active.id, `Maintenance mute removed for ${formatZoneShort(zone)}.`);
      return;
    }
    setMuteMinutes(60);
    setMuteReason("");
    setMuteTarget({
      ruleType: "maintenance_zone",
      label: `${formatZoneShort(zone)} (${zone})`,
      zone,
    });
  }

  function openDeviceMuteFlow(device: DeviceRecord) {
    const active = mutedDeviceMap.get(device.id);
    if (active) {
      void unmuteRule(active.id, `Maintenance mute removed for ${device.name}.`);
      return;
    }
    setMuteMinutes(60);
    setMuteReason("");
    setMuteTarget({
      ruleType: "maintenance_device",
      label: `${device.name} (${device.ip_address})`,
      zone: device.zone,
      deviceId: device.id,
    });
  }

  async function unmuteRule(ruleId: number, successMsg: string) {
    setMuteMsg("");
    try {
      await client.deleteSuppression(ruleId);
      setMuteMsg(successMsg);
      await onRefresh();
    } catch (err) {
      setMuteMsg(err instanceof Error ? err.message : "Failed to remove maintenance mute");
    }
  }

  async function confirmMute() {
    if (!muteTarget || !muteReason.trim()) return;
    setMuteBusy(true);
    setMuteMsg("");
    try {
      await client.createSuppression({
        rule_type: muteTarget.ruleType,
        zone: muteTarget.zone,
        device_id: muteTarget.deviceId ?? null,
        duration_minutes: Math.max(1, Math.min(1440, muteMinutes)),
        reason: muteReason.trim(),
      });
      setMuteMsg(
        `Muted alerts for ${muteTarget.label} for ${muteMinutes}m (${muteReason.trim()}).`
      );
      setMuteTarget(null);
      setMuteReason("");
      await onRefresh();
    } catch (err) {
      setMuteMsg(err instanceof Error ? err.message : "Failed to create maintenance mute");
    } finally {
      setMuteBusy(false);
    }
  }

  function computeAssetRisk(dev: DeviceRecord): { label: string; badge: string } {
    const st = deviceStats.get(dev.id);
    if (!dev.is_reachable) {
      return { label: "CRITICAL", badge: severityBadgeClass("CRITICAL") };
    }
    if (st?.highestSeverity) {
      return { label: st.highestSeverity, badge: severityBadgeClass(st.highestSeverity) };
    }
    if (calibrationMode) {
      return { label: "UNKNOWN", badge: "border-white/15 bg-white/6 text-[#C5CBD8]" };
    }
    return { label: "NORMAL", badge: "border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]" };
  }

  return (
    <div className="space-y-4">
      {muteMsg && (
        <div className="rounded-xl border border-[#FFEBB9]/35 bg-[#FFEBB9]/10 px-4 py-2 text-xs text-[#FFEBB9]">
          {muteMsg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className={`siem-card p-5 ${selectedDevice ? "xl:col-span-8" : "xl:col-span-12"}`}>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-[15px] font-medium text-[#F4F6FA]">
                IEC 62443 OT Asset Inventory ({filteredDevices.length} of {devices.length} Devices · {zones.length} Zones)
              </h3>
              <p className="text-xs text-[#A3ABBD]">
                Click any asset row to inspect live risk context, correlated incidents, and Syslog activity
              </p>
            </div>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#8E96AA]" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter name, IP, PLC..."
                className="w-52 rounded-lg border border-white/12 bg-[#0D1017] py-1.5 pl-8 pr-3 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
              />
            </div>
          </div>

          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              <button
                onClick={() => setZoneFilter("ALL")}
                className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                  zoneFilter === "ALL"
                    ? "border-[#38BDF8]/55 bg-[#38BDF8]/15 text-[#E0F2FE]"
                    : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:text-[#F4F6FA]"
                }`}
              >
                All Zones
              </button>
              {zones.map((z) => (
                <button
                  key={z}
                  onClick={() => setZoneFilter(z)}
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                    zoneFilter === z
                      ? "border-[#38BDF8]/55 bg-[#38BDF8]/15 text-[#E0F2FE]"
                      : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:text-[#F4F6FA]"
                  }`}
                >
                  {formatZoneShort(z)}
                  {mutedZoneMap.has(z) && " 🔇"}
                </button>
              ))}
            </div>

            {zoneFilter !== "ALL" && (
              <button
                onClick={() => openZoneMuteFlow(zoneFilter)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-xs font-medium transition ${
                  mutedZoneMap.has(zoneFilter)
                    ? "border-[#FFEBB9]/45 bg-[#FFEBB9]/15 text-[#FFEBB9]"
                    : "border-white/12 bg-white/5 text-[#E4E8F0] hover:border-[#F96246]/50"
                }`}
              >
                <BellOff className="h-3.5 w-3.5" />
                {mutedZoneMap.has(zoneFilter)
                  ? `Unmute Zone (${mutedZoneMap.get(zoneFilter)?.remaining_minutes}m left)`
                  : "Maintenance Mute Zone"}
              </button>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/10 text-[#A3ABBD]">
                <tr>
                  <th className="py-2 pr-3">Device</th>
                  <th className="py-2 pr-3">IP</th>
                  <th className="py-2 pr-3">Zone</th>
                  {!selectedDevice && <th className="py-2 pr-3">SL / Crit</th>}
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3 text-right">Open</th>
                  <th className="py-2 pr-3">
                    <span className="inline-flex items-center gap-1">
                      Risk
                      <InfoTip text="Device risk equals CRITICAL if unreachable, otherwise highest open incident severity (use Open count to distinguish 1 vs recurring alerts). Shows UNKNOWN while baseline calibration is active." />
                    </span>
                  </th>
                  {!selectedDevice && <th className="py-2 pr-3">Last Alert</th>}
                  <th className="py-2 text-right">Mute</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {filteredDevices.map((d) => {
                  const devMuted = mutedDeviceMap.get(d.id);
                  const zoneMuted = mutedZoneMap.get(d.zone);
                  const st = deviceStats.get(d.id);
                  const risk = computeAssetRisk(d);
                  const isSelected = selectedDeviceId === d.id;

                  return (
                    <tr
                      key={d.id}
                      onClick={() => setSelectedDeviceId(isSelected ? null : d.id)}
                      className={`cursor-pointer transition ${
                        isSelected ? "bg-[#38BDF8]/12" : "hover:bg-white/[0.03]"
                      }`}
                    >
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-[#F4F6FA]">{d.name}</div>
                        <div className="text-[10px] uppercase text-[#9AA2B5]">{d.device_type}</div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[#FFEBB9]">{d.ip_address}</td>
                      <td className="py-2.5 pr-3 text-[#D6DBE6]" title={d.zone}>
                        {formatZoneShort(d.zone)}
                      </td>
                      {!selectedDevice && (
                        <td className="py-2.5 pr-3 font-mono text-[11px]">
                          <span className="text-[#C5CBD8]">{d.security_level}</span>
                          <span className="text-[#8E96AA]"> · </span>
                          <span className="uppercase text-[#FFEBB9]">{d.criticality}</span>
                        </td>
                      )}
                      <td className="py-2.5 pr-3">
                        <span
                          className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            d.is_reachable
                              ? "bg-[#22C55E]/15 text-[#86EFAC]"
                              : "bg-[#F9103A]/20 text-[#F9103A]"
                          }`}
                        >
                          {d.is_reachable ? "● UP" : "● DOWN"}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono">
                        {st && st.openCount > 0 ? (
                          <span className="rounded-full bg-[#F9103A]/18 px-2 py-0.5 font-semibold text-[#F96246]">
                            {st.openCount}
                          </span>
                        ) : (
                          <span className="text-[#8E96AA]">0</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={`inline-flex whitespace-nowrap rounded-full border px-2 py-0.5 text-[10px] font-semibold ${risk.badge}`}
                        >
                          {risk.label}
                        </span>
                      </td>
                      {!selectedDevice && (
                        <td className="py-2.5 pr-3 whitespace-nowrap font-mono text-[11px] text-[#A3ABBD]">
                          {st?.lastAlertAt ? formatRelativeTime(st.lastAlertAt) : "No alerts"}
                        </td>
                      )}
                      <td className="py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                        {zoneMuted ? (
                          <span className="whitespace-nowrap font-mono text-[10px] text-[#FFEBB9]">
                            Zone Muted ({zoneMuted.remaining_minutes}m)
                          </span>
                        ) : (
                          <button
                            onClick={() => openDeviceMuteFlow(d)}
                            className={`whitespace-nowrap rounded border px-2 py-0.5 text-[10px] font-medium transition ${
                              devMuted
                                ? "border-[#FFEBB9]/45 bg-[#FFEBB9]/15 text-[#FFEBB9]"
                                : "border-white/12 bg-white/5 text-[#C5CBD8] hover:border-[#F96246]/50 hover:text-[#F4F6FA]"
                            }`}
                          >
                            {devMuted ? `Unmute (${devMuted.remaining_minutes}m)` : "Mute..."}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Asset Detail Inspector Panel */}
        {selectedDevice && (
          <div className="siem-card flex flex-col justify-between space-y-4 p-5 xl:col-span-4">
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2 border-b border-white/8 pb-3">
                <div className="flex items-start gap-2.5">
                  <Server className="mt-0.5 h-4 w-4 shrink-0 text-[#F96246]" />
                  <div>
                    <h4 className="text-sm font-semibold text-[#F4F6FA]">{selectedDevice.name}</h4>
                    <p className="font-mono text-xs text-[#FFEBB9]">{selectedDevice.ip_address}</p>
                  </div>
                </div>
                <button
                  onClick={() => setSelectedDeviceId(null)}
                  aria-label="Close asset detail"
                  className="rounded p-1 text-[#A3ABBD] hover:text-[#F4F6FA]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="siem-card-soft p-2.5">
                  <div className="text-[10px] uppercase text-[#9AA2B5]">IEC 62443 Zone</div>
                  <div className="mt-0.5 font-medium text-[#F4F6FA]">
                    {formatZoneFull(selectedDevice.zone)}
                  </div>
                </div>
                <div className="siem-card-soft p-2.5">
                  <div className="text-[10px] uppercase text-[#9AA2B5]">Conduit / SL</div>
                  <div className="mt-0.5 font-mono text-[#E4E8F0]">
                    {selectedDevice.conduit} · {selectedDevice.security_level}
                  </div>
                </div>
                <div className="siem-card-soft p-2.5">
                  <div className="text-[10px] uppercase text-[#9AA2B5]">Open Incidents</div>
                  <div className="mt-0.5 font-mono text-base font-semibold text-[#F96246]">
                    {selectedDeviceStats?.openCount ?? 0}
                  </div>
                </div>
                <div className="siem-card-soft p-2.5">
                  <div className="text-[10px] uppercase text-[#9AA2B5]">Last Ping Latency</div>
                  <div className="mt-0.5 font-mono text-base font-semibold text-[#F4F6FA]">
                    {selectedDevice.last_latency_ms !== null
                      ? `${selectedDevice.last_latency_ms.toFixed(1)} ms`
                      : "—"}
                  </div>
                </div>
              </div>

              {/* Recent Incidents on This Asset */}
              <div>
                <div className="mb-2 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-[#A3ABBD]">
                  <span>Recent Asset Incidents ({selectedDeviceStats?.totalCount ?? 0})</span>
                </div>
                {selectedDeviceStats && selectedDeviceStats.incidents.length > 0 ? (
                  <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                    {selectedDeviceStats.incidents.slice(0, 6).map((inc) => (
                      <button
                        key={inc.id}
                        onClick={() => onInspectIncident(inc.id)}
                        className="flex w-full items-center justify-between gap-2 rounded-lg border border-white/8 bg-[#0D1017] px-3 py-2 text-left text-xs transition hover:border-[#F96246]/50"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${severityBadgeClass(inc.severity)}`}
                            >
                              {inc.severity}
                            </span>
                            <span className="truncate font-medium text-[#F4F6FA]">
                              #{inc.id} {inc.attack_type}
                            </span>
                          </div>
                          <div className="mt-0.5 text-[10px] text-[#A3ABBD]">
                            {formatStatusLabel(inc.status)} · {formatHits(inc.hit_count)} ·{" "}
                            {formatRelativeTime(inc.last_seen)}
                          </div>
                        </div>
                        <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-[#A3ABBD]" />
                      </button>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#9AA2B5]">No anomalies or incidents recorded on this asset.</p>
                )}
              </div>

              {/* Recent Syslog on This Asset */}
              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#A3ABBD]">
                  Asset Syslog ({selectedDeviceSyslog.length})
                </div>
                {selectedDeviceSyslog.length > 0 ? (
                  <div className="max-h-36 space-y-1 overflow-y-auto text-[11px]">
                    {selectedDeviceSyslog.map((s) => (
                      <div key={s.id} className="rounded border border-white/6 bg-[#0B0D14] px-2.5 py-1.5">
                        <span className="font-mono text-[#9AA2B5]">{s.timestamp.slice(11, 19)}</span>{" "}
                        <span className="font-semibold text-[#FFEBB9]">{s.severity}:</span>{" "}
                        <span className="text-[#D6DBE6]">{s.message}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#9AA2B5]">No recent Syslog entries for this asset.</p>
                )}
              </div>
            </div>

            <button
              onClick={() => openDeviceMuteFlow(selectedDevice)}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-white/12 bg-white/5 px-3 py-2 text-xs font-medium text-[#FFEBB9] transition hover:border-[#F96246]/50 hover:bg-white/10"
            >
              <BellOff className="h-3.5 w-3.5" />
              {mutedDeviceMap.has(selectedDevice.id)
                ? `Remove Maintenance Mute (${mutedDeviceMap.get(selectedDevice.id)?.remaining_minutes}m left)`
                : "Schedule Maintenance Mute..."}
            </button>
          </div>
        )}
      </div>

      <div className="siem-card p-5">
        <h3 className="mb-3 text-[15px] font-medium text-[#F4F6FA]">Recent Syslog Events</h3>
        {syslog.length === 0 ? (
          <p className="text-sm text-[#A3ABBD]">No syslog messages recorded yet.</p>
        ) : (
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/10 text-[#A3ABBD]">
                <tr>
                  <th className="py-1.5 pr-3">Time</th>
                  <th className="py-1.5 pr-3">Severity</th>
                  <th className="py-1.5 pr-3">Device</th>
                  <th className="py-1.5">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {syslog.map((s) => (
                  <tr key={s.id}>
                    <td className="py-1.5 pr-3 font-mono text-[#A3ABBD]">{s.timestamp.slice(11, 19)}</td>
                    <td className="py-1.5 pr-3 font-semibold text-[#F96246]">{s.severity}</td>
                    <td className="py-1.5 pr-3 font-mono text-[#D6DBE6]">
                      {s.device_id ? `d${s.device_id}` : s.source_ip || "-"}
                    </td>
                    <td className="py-1.5 text-[#E4E8F0]">{s.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Maintenance Mute Confirmation Modal (Duration + Mandatory Reason) */}
      {muteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
          <div className="siem-card w-full max-w-md space-y-4 p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-[#FFEBB9]" />
                <h3 className="text-base font-semibold text-[#F4F6FA]">
                  Confirm Maintenance Mute
                </h3>
              </div>
              <button
                onClick={() => setMuteTarget(null)}
                className="rounded p-1 text-[#A3ABBD] hover:text-[#F4F6FA]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="text-xs text-[#C5CBD8]">
              Suppress new anomaly alerts for <strong className="text-[#FFEBB9]">{muteTarget.label}</strong> during
              authorized maintenance. Anomaly scores will continue recording transparently with a suppression tag.
            </p>

            <div className="space-y-2">
              <label className="flex items-center gap-1.5 text-xs font-medium text-[#E4E8F0]">
                <Clock className="h-3.5 w-3.5 text-[#A3ABBD]" />
                Mute Duration (minutes)
              </label>
              <div className="flex flex-wrap gap-1.5">
                {MUTE_DURATIONS.map((mins) => (
                  <button
                    key={mins}
                    type="button"
                    onClick={() => setMuteMinutes(mins)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs transition ${
                      muteMinutes === mins
                        ? "border-[#F96246] bg-[#F96246]/20 text-[#FFEBB9]"
                        : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:border-white/25"
                    }`}
                  >
                    {mins >= 60 ? `${mins / 60}h` : `${mins}m`}
                  </button>
                ))}
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={muteMinutes}
                  onChange={(e) => setMuteMinutes(Number(e.target.value))}
                  aria-label="Custom duration minutes"
                  className="w-20 rounded-md border border-white/12 bg-[#0A0C12] px-2 py-1 font-mono text-xs text-[#F4F6FA]"
                />
              </div>
            </div>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-[#E4E8F0]">
                Maintenance Reason / Change Ticket <span className="text-[#F9103A]">*</span>
              </label>
              <div className="flex flex-wrap gap-1.5">
                {MUTE_REASON_PRESETS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setMuteReason(preset)}
                    className={`rounded-md border px-2 py-1 text-[11px] transition ${
                      muteReason === preset
                        ? "border-[#F96246] bg-[#F96246]/20 text-[#FFEBB9]"
                        : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:border-white/25 hover:text-[#F4F6FA]"
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
              <textarea
                value={muteReason}
                onChange={(e) => setMuteReason(e.target.value)}
                rows={2}
                placeholder="Enter maintenance justification (logged to audit trail)..."
                className="w-full rounded-lg border border-white/15 bg-[#0A0C12] p-2.5 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
              />
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => setMuteTarget(null)}
                className="rounded-lg border border-white/12 px-3.5 py-1.5 text-xs font-medium text-[#D6DBE6] hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                disabled={muteBusy || !muteReason.trim()}
                onClick={confirmMute}
                className="rounded-lg bg-[#F96246] px-4 py-1.5 text-xs font-semibold text-white transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Confirm Mute ({muteMinutes}m)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
