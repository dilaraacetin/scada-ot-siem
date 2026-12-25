import { BellOff, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { SiemApiClient } from "../api/client";
import type {
  ConduitPolicyRule,
  DeviceRecord,
  IncidentRecord,
  SuppressionRule,
  SyslogRecord,
} from "../api/types";
import { AssetDetailInspector } from "../components/assets/AssetDetailInspector";
import { ConduitPolicyTable } from "../components/assets/ConduitPolicyTable";
import { MaintenanceMuteModal } from "../components/assets/MaintenanceMuteModal";
import { SyslogTable } from "../components/assets/SyslogTable";
import { VulnerabilityTable } from "../components/assets/VulnerabilityTable";
import {
  type MuteTarget,
  computeAssetRisk,
  computeDeviceStats,
  filterDevices,
} from "../components/assets/assetUtils";
import { InfoTip } from "../components/InfoTip";
import { KpiStrip, PageHeader } from "../components/layout/PageHeader";
import { formatRelativeTime } from "../utils/format";
import { formatZoneShort } from "../utils/otGlossary";

interface Props {
  client: SiemApiClient;
  devices: DeviceRecord[];
  incidents: IncidentRecord[];
  syslog: SyslogRecord[];
  suppressions: SuppressionRule[];
  conduitPolicies?: ConduitPolicyRule[];
  calibrationMode?: boolean;
  initialZoneFilter?: string;
  activeSubTab: string;
  onSubTabChange: (sub: string) => void;
  onZoneFilterChange?: (zone: string) => void;
  onInspectIncident: (id: number) => void;
  onRefresh: () => Promise<void>;
}

export function AssetsPage({
  client,
  devices,
  incidents,
  syslog,
  suppressions,
  conduitPolicies = [],
  calibrationMode = false,
  initialZoneFilter = "ALL",
  activeSubTab,
  onSubTabChange,
  onZoneFilterChange,
  onInspectIncident,
  onRefresh,
}: Props) {
  const subTab = ["inventory", "vulnerabilities", "conduits", "syslog"].includes(activeSubTab)
    ? activeSubTab
    : "inventory";

  const [zoneFilter, setZoneFilter] = useState<string>(initialZoneFilter);
  const [search, setSearch] = useState<string>("");
  const [muteMsg, setMuteMsg] = useState<string>("");
  const [selectedDeviceId, setSelectedDeviceId] = useState<number | null>(null);

  const [muteTarget, setMuteTarget] = useState<MuteTarget | null>(null);
  const [muteMinutes, setMuteMinutes] = useState<number>(60);
  const [muteReason, setMuteReason] = useState<string>("");
  const [muteBusy, setMuteBusy] = useState<boolean>(false);

  useEffect(() => {
    setZoneFilter(initialZoneFilter);
  }, [initialZoneFilter]);

  function updateZoneFilter(nextZone: string) {
    setZoneFilter(nextZone);
    onZoneFilterChange?.(nextZone);
  }

  const zones = useMemo(() => Array.from(new Set(devices.map((d) => d.zone))), [devices]);
  const deviceStats = useMemo(() => computeDeviceStats(incidents), [incidents]);
  const filteredDevices = useMemo(
    () => filterDevices(devices, zoneFilter, search),
    [devices, zoneFilter, search]
  );

  const onlineCount = useMemo(() => devices.filter((d) => d.is_reachable).length, [devices]);
  const unpatchedDevices = useMemo(
    () => devices.filter((d) => (d.advisories?.length ?? 0) > 0).length,
    [devices]
  );
  const totalCriticalCves = useMemo(
    () => devices.reduce((sum, d) => sum + (d.critical_cve_count ?? 0), 0),
    [devices]
  );
  const uniqueCveCount = useMemo(() => {
    const ids = new Set<string>();
    for (const d of devices) {
      for (const a of d.advisories ?? []) ids.add(`${a.cve_id}:${a.advisory_id}`);
    }
    return ids.size;
  }, [devices]);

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

  function openZoneMuteFlow(zone: string) {
    const active = mutedZoneMap.get(zone);
    if (active) {
      void unmuteRule(active.id, `Maintenance mute removed for ${formatZoneShort(zone)}.`);
      return;
    }
    setMuteMinutes(60);
    setMuteReason("");
    setMuteTarget({ ruleType: "maintenance_zone", label: `${formatZoneShort(zone)} (${zone})`, zone });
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
      setMuteMsg(`Muted alerts for ${muteTarget.label} for ${muteMinutes}m (${muteReason.trim()}).`);
      setMuteTarget(null);
      setMuteReason("");
      await onRefresh();
    } catch (err) {
      setMuteMsg(err instanceof Error ? err.message : "Failed to create maintenance mute");
    } finally {
      setMuteBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="OT Infrastructure"
        subtitle="IEC 62443 asset inventory, Siemens firmware/CVE posture, conduit policies, and live Syslog"
        subTabs={[
          { id: "inventory", label: "Asset Inventory", count: devices.length },
          { id: "vulnerabilities", label: "Vulnerabilities (CVEs)", count: uniqueCveCount },
          { id: "conduits", label: "Conduit Policies", count: conduitPolicies.length },
          { id: "syslog", label: "Syslog Stream", count: syslog.length },
        ]}
        activeSubTab={subTab}
        onSubTabChange={onSubTabChange}
      />

      <KpiStrip
        items={[
          {
            label: "Assets Online",
            value: `${onlineCount}/${devices.length}`,
            accent: onlineCount < devices.length ? "crimson" : "green",
            caption: `Across ${zones.length} segmented IEC 62443 zones`,
          },
          {
            label: "Unpatched Assets",
            value: unpatchedDevices,
            accent: unpatchedDevices > 0 ? "coral" : "green",
            caption: `${devices.length - unpatchedDevices} controllers running patched firmware`,
          },
          {
            label: "Critical CVE Exposures",
            value: totalCriticalCves,
            accent: totalCriticalCves > 0 ? "crimson" : "default",
            caption: `${uniqueCveCount} distinct ProductCERT / OT advisories`,
          },
          {
            label: "Conduit Rules",
            value: conduitPolicies.length,
            accent: "cream",
            caption: `${conduitPolicies.filter((p) => p.action === "DENY").length} strict DENY segment isolation rules`,
          },
        ]}
      />

      {muteMsg && (
        <div className="rounded-xl border border-[#E4E4E7]/35 bg-[#E4E4E7]/10 px-4 py-2 text-xs text-[#E4E4E7]">
          {muteMsg}
        </div>
      )}

      {subTab === "inventory" && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          <div className={`siem-card p-5 ${selectedDevice ? "xl:col-span-8" : "xl:col-span-12"}`}>
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[14px] font-semibold text-[#FAFAFA]">
                  Asset Inventory ({filteredDevices.length} of {devices.length})
                </h2>
                <p className="mt-0.5 text-xs text-[#71717A]">
                  Select any OT asset to inspect CVE remediation, correlated incidents, and Syslog activity
                </p>
              </div>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#667085]" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter name, IP, PLC..."
                  className="w-52 rounded-lg border border-white/[0.09] bg-[#09090B] py-1.5 pl-8 pr-3 text-xs text-[#FAFAFA] placeholder-[#667085] focus:border-white/30 focus:outline-none"
                />
              </div>
            </div>

            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-1.5">
                <button
                  onClick={() => updateZoneFilter("ALL")}
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                    zoneFilter === "ALL"
                      ? "border-white/25 bg-white/[0.08] text-[#FAFAFA]"
                      : "border-white/[0.08] bg-[#09090B] text-[#939CB0] hover:text-[#FAFAFA]"
                  }`}
                >
                  All Zones
                </button>
                {zones.map((z) => (
                  <button
                    key={z}
                    onClick={() => updateZoneFilter(z)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                      zoneFilter === z
                        ? "border-white/25 bg-white/[0.08] text-[#FAFAFA]"
                        : "border-white/[0.08] bg-[#09090B] text-[#939CB0] hover:text-[#FAFAFA]"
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
                      ? "border-[#E4E4E7]/45 bg-[#E4E4E7]/12 text-[#E4E4E7]"
                      : "border-white/10 bg-white/[0.04] text-[#E4E4E7] hover:border-white/25"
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
                <thead className="border-b border-white/[0.08] text-[#7D869B]">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Device</th>
                    <th className="py-2 pr-3 font-medium">IP</th>
                    <th className="py-2 pr-3 font-medium">Zone</th>
                    {!selectedDevice && <th className="py-2 pr-3 font-medium">Firmware / CVEs</th>}
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 text-right font-medium">Open</th>
                    <th className="py-2 pr-3 font-medium">
                      <span className="inline-flex items-center gap-1">
                        Risk
                        <InfoTip text="Device risk equals CRITICAL if unreachable, otherwise highest open incident severity. Shows UNKNOWN during baseline calibration." />
                      </span>
                    </th>
                    {!selectedDevice && <th className="py-2 pr-3 font-medium">Last Alert</th>}
                    <th className="py-2 text-right font-medium">Mute</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05]">
                  {filteredDevices.map((d) => {
                    const devMuted = mutedDeviceMap.get(d.id);
                    const zoneMuted = mutedZoneMap.get(d.zone);
                    const st = deviceStats.get(d.id);
                    const risk = computeAssetRisk(d, st, calibrationMode);
                    const isSelected = selectedDeviceId === d.id;

                    return (
                      <tr
                        key={d.id}
                        onClick={() => setSelectedDeviceId(isSelected ? null : d.id)}
                        className={`cursor-pointer transition ${
                          isSelected ? "bg-[#FAFAFA]/10" : "hover:bg-white/[0.025]"
                        }`}
                      >
                        <td className="py-3 pr-3">
                          <div className="font-medium text-[#FAFAFA]">{d.name}</div>
                          <div className="text-[10px] uppercase text-[#7D869B]">{d.device_type}</div>
                        </td>
                        <td className="py-3 pr-3 font-mono text-[#E4E4E7]">{d.ip_address}</td>
                        <td className="py-3 pr-3 text-[#D4D4D8]" title={d.zone}>
                          {formatZoneShort(d.zone)}
                        </td>
                        {!selectedDevice && (
                          <td className="py-3 pr-3 font-mono text-[11px]">
                            <span className="text-[#D4D4D8]">{d.firmware_version || "—"}</span>
                            {(d.advisories?.length ?? 0) > 0 ? (
                              <span
                                className={`ml-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                                  (d.critical_cve_count ?? 0) > 0
                                    ? "bg-[#EF4444]/18 text-[#FCA5A5]"
                                    : "bg-[#EAB308]/14 text-[#FEF08A]"
                                }`}
                              >
                                {d.advisories?.length} CVE{(d.advisories?.length ?? 0) === 1 ? "" : "s"}
                              </span>
                            ) : (
                              <span className="ml-1.5 text-[10px] text-[#86EFAC]">Patched</span>
                            )}
                          </td>
                        )}
                        <td className="py-3 pr-3">
                          <span
                            className={`inline-flex items-center gap-1 whitespace-nowrap font-mono text-[11px] font-medium ${
                              d.is_reachable ? "text-[#86EFAC]" : "text-[#EF4444]"
                            }`}
                          >
                            ● {d.is_reachable ? "UP" : "DOWN"}
                          </span>
                        </td>
                        <td className="py-3 pr-3 text-right font-mono tabular-nums">
                          {st && st.openCount > 0 ? (
                            <span className="rounded bg-[#EF4444]/18 px-1.5 py-0.5 font-semibold text-[#E4E4E7]">
                              {st.openCount}
                            </span>
                          ) : (
                            <span className="text-[#667085]">0</span>
                          )}
                        </td>
                        <td className="py-3 pr-3">
                          <span
                            className={`inline-flex whitespace-nowrap rounded border px-2 py-0.5 text-[10px] font-semibold ${risk.badge}`}
                          >
                            {risk.label}
                          </span>
                        </td>
                        {!selectedDevice && (
                          <td className="py-3 pr-3 whitespace-nowrap font-mono text-[11px] text-[#71717A]">
                            {st?.lastAlertAt ? formatRelativeTime(st.lastAlertAt) : "—"}
                          </td>
                        )}
                        <td className="py-3 text-right" onClick={(e) => e.stopPropagation()}>
                          {zoneMuted ? (
                            <span className="whitespace-nowrap font-mono text-[10px] text-[#E4E4E7]">
                              Zone ({zoneMuted.remaining_minutes}m)
                            </span>
                          ) : (
                            <button
                              onClick={() => openDeviceMuteFlow(d)}
                              className={`whitespace-nowrap rounded border px-2 py-0.5 text-[10px] font-medium transition ${
                                devMuted
                                  ? "border-[#E4E4E7]/45 bg-[#E4E4E7]/12 text-[#E4E4E7]"
                                  : "border-white/10 bg-white/[0.03] text-[#A1A1AA] hover:border-white/25 hover:text-[#FAFAFA]"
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

          {selectedDevice && (
            <AssetDetailInspector
              device={selectedDevice}
              stats={selectedDeviceStats}
              syslog={selectedDeviceSyslog}
              activeMute={mutedDeviceMap.get(selectedDevice.id)}
              onClose={() => setSelectedDeviceId(null)}
              onInspectIncident={onInspectIncident}
              onMuteClick={openDeviceMuteFlow}
            />
          )}
        </div>
      )}

      {subTab === "vulnerabilities" && (
        <VulnerabilityTable
          devices={devices}
          onInspectZone={(zone) => {
            updateZoneFilter(zone);
            onSubTabChange("inventory");
          }}
        />
      )}

      {subTab === "conduits" && <ConduitPolicyTable policies={conduitPolicies} />}

      {subTab === "syslog" && <SyslogTable syslog={syslog} />}

      <MaintenanceMuteModal
        target={muteTarget}
        minutes={muteMinutes}
        reason={muteReason}
        busy={muteBusy}
        onMinutesChange={setMuteMinutes}
        onReasonChange={setMuteReason}
        onClose={() => setMuteTarget(null)}
        onConfirm={confirmMute}
      />
    </div>
  );
}
