import {
  Bell,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  FlaskConical,
  KeyRound,
  Server,
  Settings,
  Sparkles,
  UserCheck,
  Wrench,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  ANALYST_API_KEY,
  DEFAULT_API_BASE,
  DEFAULT_API_KEY,
  SiemApiClient,
  buildWsUrl,
} from "./api/client";
import type {
  AnomalyStatus,
  AuditRecord,
  BenchmarkResponse,
  DeviceRecord,
  IncidentRecord,
  ScorePoint,
  SuppressionRule,
  SyslogRecord,
} from "./api/types";
import { AssetsPage } from "./pages/AssetsPage";
import { BenchmarksPage } from "./pages/BenchmarksPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SimulatorPage } from "./pages/SimulatorPage";
import { alertBannerGradient } from "./utils/format";

type TabId = "overview" | "incidents" | "benchmarks" | "assets" | "simulator" | "settings";

const TAB_META: Record<TabId, { section: string; title: string }> = {
  assets: { section: "OT Assets", title: "Asset Inventory & Zones" },
  overview: { section: "Security", title: "Security Overview" },
  incidents: { section: "Security", title: "Incidents & Triage" },
  benchmarks: { section: "Security", title: "Model Benchmarks" },
  simulator: { section: "Operations", title: "Attack Simulator" },
  settings: { section: "Operations", title: "Engine Settings" },
};

export function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(true);
  const [securityGroupOpen, setSecurityGroupOpen] = useState<boolean>(true);
  const [opsGroupOpen, setOpsGroupOpen] = useState<boolean>(true);
  const [bannerDismissed, setBannerDismissed] = useState<boolean>(false);
  const [streamPaused, setStreamPaused] = useState<boolean>(false);
  const streamPausedRef = useRef(false);
  streamPausedRef.current = streamPaused;

  const [assetsZoneFilter, setAssetsZoneFilter] = useState<string>("ALL");
  const [apiKey, setApiKey] = useState<string>(DEFAULT_API_KEY);
  const client = useMemo(() => new SiemApiClient(DEFAULT_API_BASE, apiKey), [apiKey]);
  const isDemoKeyMode = apiKey === DEFAULT_API_KEY || apiKey === ANALYST_API_KEY;
  const isAdminSession = apiKey !== ANALYST_API_KEY;

  const [status, setStatus] = useState<AnomalyStatus | null>(null);
  const [scores, setScores] = useState<ScorePoint[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [incidentTotal, setIncidentTotal] = useState<number>(0);
  const [statusCounts, setStatusCounts] = useState<Record<string, number>>({});
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [syslog, setSyslog] = useState<SyslogRecord[]>([]);
  const [benchmark, setBenchmark] = useState<BenchmarkResponse | null>(null);
  const [benchmarkLoading, setBenchmarkLoading] = useState<boolean>(false);
  const [auditLogs, setAuditLogs] = useState<AuditRecord[]>([]);
  const [suppressions, setSuppressions] = useState<SuppressionRule[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [error, setError] = useState<string>("");

  const refreshCore = useCallback(async () => {
    try {
      const [st, sc, incs, devs] = await Promise.all([
        client.getStatus(),
        client.getRecentScores(undefined, 120),
        client.getIncidents("ALL", 120),
        client.getDevices(),
      ]);
      setStatus(st);
      if (!streamPausedRef.current) {
        setScores(sc);
      }
      setIncidents(incs.items);
      setIncidentTotal(incs.total);
      if (incs.status_counts) {
        setStatusCounts(incs.status_counts);
      }
      setDevices(devs);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Backend unreachable");
    }
  }, [client]);

  const refreshTabExtras = useCallback(async () => {
    try {
      if (tab === "benchmarks") {
        setBenchmarkLoading(true);
        try {
          setBenchmark(await client.getBenchmark());
        } finally {
          setBenchmarkLoading(false);
        }
      } else if (tab === "assets") {
        const [logs, rules] = await Promise.all([client.getSyslog(50), client.getSuppressions()]);
        setSyslog(logs);
        setSuppressions(rules);
      } else if (tab === "settings") {
        const [logs, rules] = await Promise.all([client.getAuditLogs(40), client.getSuppressions()]);
        setAuditLogs(logs);
        setSuppressions(rules);
      }
    } catch {
      // handled by core error state
    }
  }, [client, tab]);

  useEffect(() => {
    void refreshCore();
    const timer = window.setInterval(() => void refreshCore(), 6000);
    return () => window.clearInterval(timer);
  }, [refreshCore]);

  useEffect(() => {
    void refreshTabExtras();
  }, [refreshTabExtras]);

  useEffect(() => {
    const ws = new WebSocket(buildWsUrl(DEFAULT_API_BASE, apiKey));
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onerror = () => setWsConnected(false);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data) as { type: string; data?: ScorePoint };
        if (msg.type === "score" && msg.data) {
          const point = msg.data;
          if (!streamPausedRef.current) {
            setScores((prev) => [...prev.slice(-119), point]);
          }
          if (point.incident_id !== null) {
            setBannerDismissed(false);
            void refreshCore();
          }
        } else if (msg.type === "incident_updated") {
          void refreshCore();
        }
      } catch {
        // ignore malformed frames
      }
    };
    return () => ws.close();
  }, [apiKey, refreshCore]);

  const sevRank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  const untriagedOpen = incidents.filter((i) => i.status === "OPEN");
  const topOpenIncident =
    [...untriagedOpen].sort((a, b) => (sevRank[b.severity] ?? 0) - (sevRank[a.severity] ?? 0))[0] ??
    incidents.find((i) => i.status === "INVESTIGATING");
  const showTopStrip = !bannerDismissed && Boolean(topOpenIncident);

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#090B11] text-[#F4F6FA]">
      {showTopStrip && topOpenIncident && (
        <div
          className="relative flex shrink-0 items-center justify-center gap-3 px-10 py-2 text-xs font-medium text-[#F4F6FA]"
          style={{ background: alertBannerGradient(topOpenIncident.severity) }}
        >
          <span className="inline-flex items-center gap-2 truncate">
            {topOpenIncident.is_simulated && (
              <span className="shrink-0 rounded bg-black/35 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#E9D5FF]">
                SIMULATED
              </span>
            )}
            <span className="font-semibold text-[#FFEBB9]">
              {topOpenIncident.severity} OT Alert:
            </span>
            <span className="truncate">
              #{topOpenIncident.id} {topOpenIncident.attack_type} on{" "}
              {topOpenIncident.affected_device_name || "SCADA Zone"} · MITRE {topOpenIncident.mitre_id}
            </span>
          </span>
          <button
            onClick={() => {
              setSelectedIncidentId(topOpenIncident.id);
              setTab("incidents");
            }}
            className="shrink-0 font-semibold text-[#FFEBB9] underline-offset-4 hover:underline"
          >
            Inspect Incident →
          </button>
          <button
            onClick={() => setBannerDismissed(true)}
            aria-label="Dismiss alert bar"
            className="absolute right-3 rounded p-1 text-white/80 transition hover:bg-black/25 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div className="flex flex-1 overflow-hidden">
        {sidebarOpen && (
          <aside className="flex w-56 shrink-0 flex-col justify-between border-r border-white/8 bg-[#0C0E15] px-3 py-4">
            <div>
              <div className="mb-5 flex items-center justify-between px-2">
                <button
                  onClick={() => setTab("overview")}
                  className="text-left text-[14px] font-semibold tracking-tight text-[#F4F6FA]"
                >
                  SCADA OT-SIEM
                </button>
                <button
                  onClick={() => setSidebarOpen(false)}
                  className="flex h-6 w-6 items-center justify-center rounded-full border border-white/12 bg-white/5 text-[#A3ABBD] hover:text-[#F4F6FA]"
                  title="Collapse sidebar"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
              </div>

              <nav className="space-y-1 text-[13px]">
                <button
                  onClick={() => {
                    setAssetsZoneFilter("ALL");
                    setTab("assets");
                  }}
                  className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 transition ${
                    tab === "assets"
                      ? "bg-white/8 font-medium text-[#F4F6FA]"
                      : "text-[#A3ABBD] hover:bg-white/5 hover:text-[#F4F6FA]"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Server className="h-4 w-4 text-[#9AA2B5]" />
                    OT Assets
                  </span>
                  <span className="font-mono text-[11px] text-[#9AA2B5]">{devices.length}</span>
                </button>

                <div>
                  <button
                    onClick={() => setSecurityGroupOpen((v) => !v)}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-[#E5E9F2] transition hover:bg-white/5"
                  >
                    <span className="flex items-center gap-2.5">
                      <Sparkles className="h-4 w-4 text-[#F96246]" />
                      Security
                    </span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 text-[#9AA2B5] transition-transform ${
                        securityGroupOpen ? "rotate-180" : ""
                      }`}
                    />
                  </button>

                  {securityGroupOpen && (
                    <div className="ml-4 mt-1 space-y-0.5 border-l border-white/12 pl-3">
                      <button
                        onClick={() => setTab("overview")}
                        className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition ${
                          tab === "overview"
                            ? "font-medium text-[#F4F6FA]"
                            : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                        }`}
                      >
                        <span>Overview</span>
                        {tab === "overview" && <span className="h-1.5 w-1.5 rounded-full bg-[#38BDF8]" />}
                      </button>

                      <button
                        onClick={() => setTab("incidents")}
                        className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition ${
                          tab === "incidents"
                            ? "font-medium text-[#F4F6FA]"
                            : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                        }`}
                      >
                        <span>Incidents</span>
                        {(statusCounts.OPEN ?? untriagedOpen.length) > 0 && (
                          <span
                            title={`${statusCounts.OPEN ?? untriagedOpen.length} untriaged Open incidents`}
                            className="rounded-full bg-[#F9103A]/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#F9103A]"
                          >
                            {statusCounts.OPEN ?? untriagedOpen.length}
                          </span>
                        )}
                      </button>

                      <button
                        onClick={() => setTab("benchmarks")}
                        className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition ${
                          tab === "benchmarks"
                            ? "font-medium text-[#F4F6FA]"
                            : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                        }`}
                      >
                        <span>Benchmarks</span>
                        {tab === "benchmarks" && <span className="h-1.5 w-1.5 rounded-full bg-[#38BDF8]" />}
                      </button>
                    </div>
                  )}
                </div>

                <div>
                  <button
                    onClick={() => setOpsGroupOpen((v) => !v)}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-[#E5E9F2] transition hover:bg-white/5"
                  >
                    <span className="flex items-center gap-2.5">
                      <Wrench className="h-4 w-4 text-[#9AA2B5]" />
                      Operations
                    </span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 text-[#9AA2B5] transition-transform ${
                        opsGroupOpen ? "rotate-180" : ""
                      }`}
                    />
                  </button>

                  {opsGroupOpen && (
                    <div className="ml-4 mt-1 space-y-0.5 border-l border-white/12 pl-3">
                      <button
                        onClick={() => setTab("simulator")}
                        className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition ${
                          tab === "simulator"
                            ? "font-medium text-[#F4F6FA]"
                            : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                        }`}
                      >
                        <span className="inline-flex items-center gap-1.5">
                          <FlaskConical className="h-3.5 w-3.5 text-[#C084FC]" />
                          Attack Simulator
                        </span>
                        {tab === "simulator" && <span className="h-1.5 w-1.5 rounded-full bg-[#C084FC]" />}
                      </button>

                      <button
                        onClick={() => setTab("settings")}
                        className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition ${
                          tab === "settings"
                            ? "font-medium text-[#F4F6FA]"
                            : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                        }`}
                      >
                        <span className="inline-flex items-center gap-1.5">
                          <Settings className="h-3.5 w-3.5 text-[#9AA2B5]" />
                          Engine Settings
                        </span>
                        {tab === "settings" && <span className="h-1.5 w-1.5 rounded-full bg-[#38BDF8]" />}
                      </button>
                    </div>
                  )}
                </div>
              </nav>
            </div>

            <div className="rounded-xl border border-white/8 bg-[#10131C] p-3 text-[11px]">
              <div className="flex items-center justify-between text-[#A3ABBD]">
                <span>Engine</span>
                <span className="font-mono font-semibold uppercase text-[#FFEBB9]">
                  {status?.active_model ?? "gdn"}
                </span>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[#A3ABBD]">
                <span>Posture</span>
                <span className={status?.calibration_mode ? "text-[#FFEBB9]" : "text-[#22C55E]"}>
                  {status?.calibration_mode
                    ? `Cal ${status.total_scores}/${status.auto_calibration_target}`
                    : "Monitoring"}
                </span>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[#A3ABBD]">
                <span>Stream</span>
                <span
                  className={
                    streamPaused
                      ? "text-[#FFEBB9]"
                      : wsConnected && (status?.total_scores ?? 0) > 0
                        ? "text-[#22C55E]"
                        : wsConnected
                          ? "text-[#EAB308]"
                          : "text-[#A3ABBD]"
                  }
                >
                  {streamPaused
                    ? "⏸ Paused"
                    : wsConnected && (status?.total_scores ?? 0) > 0
                      ? "● Connected"
                      : wsConnected
                        ? "◐ No Data"
                        : "○ Polling"}
                </span>
              </div>
            </div>
          </aside>
        )}

        <main className="flex-1 overflow-y-auto px-6 py-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/8 pb-3">
            <div className="flex items-center gap-2 text-xs text-[#A3ABBD]">
              {!sidebarOpen && (
                <button
                  onClick={() => setSidebarOpen(true)}
                  className="mr-1 rounded-md border border-white/12 p-1 text-[#A3ABBD] hover:text-[#F4F6FA]"
                  title="Expand sidebar"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              )}
              <span>Dashboard</span>
              <span>›</span>
              <span>{TAB_META[tab].section}</span>
              <span>›</span>
              <span className="font-medium text-[#F4F6FA]">{TAB_META[tab].title}</span>
            </div>

            <div className="flex items-center gap-2">
              {error && (
                <span className="rounded-lg border border-[#F9103A]/40 bg-[#F9103A]/15 px-2.5 py-1 text-xs text-[#FFEBB9]">
                  API Error: {error}
                </span>
              )}

              {/* Persistent Telemetry Source Badge on every page */}
              <span
                title={
                  status?.project_mode === "lab"
                    ? "Collecting live SNMP, ICMP, and Syslog telemetry from lab OT assets"
                    : "Telemetry generated by Realistic AR(1) synthetic OT generator (switch to Lab mode in Engine Settings for real devices)"
                }
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                  status?.project_mode === "lab"
                    ? "border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]"
                    : "border-[#A855F7]/35 bg-[#A855F7]/12 text-[#E9D5FF]"
                }`}
              >
                <FlaskConical className="h-3 w-3" />
                {status?.project_mode === "lab" ? "Live Lab Telemetry" : "Synthetic Data"}
              </span>

              {/* Demo Role Switcher — neutral/blue active state (never red) */}
              {isDemoKeyMode ? (
                <div
                  className="inline-flex items-center rounded-full border border-white/12 bg-[#12151E] p-0.5 text-[11px]"
                  title="Demo RBAC role switcher (in production, roles are determined by the X-API-Key header)"
                >
                  <span className="ml-2 mr-1.5 inline-flex items-center gap-1 text-[10px] font-medium text-[#9AA2B5]">
                    <UserCheck className="h-3 w-3" />
                    Demo Role:
                  </span>
                  <button
                    onClick={() => setApiKey(DEFAULT_API_KEY)}
                    className={`rounded-full px-2.5 py-0.5 font-medium transition ${
                      isAdminSession ? "bg-[#38BDF8]/20 text-[#E0F2FE]" : "text-[#A3ABBD] hover:text-[#F4F6FA]"
                    }`}
                  >
                    Admin
                  </button>
                  <button
                    onClick={() => setApiKey(ANALYST_API_KEY)}
                    className={`rounded-full px-2.5 py-0.5 font-medium transition ${
                      !isAdminSession ? "bg-[#38BDF8]/20 text-[#E0F2FE]" : "text-[#A3ABBD] hover:text-[#F4F6FA]"
                    }`}
                  >
                    Analyst
                  </button>
                </div>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-white/12 bg-[#12151E] px-3 py-1 text-[11px] text-[#FFEBB9]">
                  <KeyRound className="h-3 w-3" />
                  Custom API Key
                </span>
              )}

              <button
                onClick={() => setTab("settings")}
                title="Engine Settings"
                className="flex h-8 w-8 items-center justify-center rounded-full border border-white/12 bg-[#12151E] text-[#A3ABBD] transition hover:border-[#F96246]/50 hover:text-[#F4F6FA]"
              >
                <Settings className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => setTab("incidents")}
                title="Untriaged Incidents"
                className="relative flex h-8 w-8 items-center justify-center rounded-full border border-white/12 bg-[#12151E] text-[#A3ABBD] transition hover:border-[#F9103A]/50 hover:text-[#F4F6FA]"
              >
                <Bell className="h-3.5 w-3.5" />
                {untriagedOpen.length > 0 && (
                  <span className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-[#F9103A]" />
                )}
              </button>
            </div>
          </div>

          <div className="mb-4 flex items-center justify-between">
            <h1 className="text-xl font-medium tracking-tight text-[#F4F6FA]">{TAB_META[tab].title}</h1>
            <span className="text-xs text-[#9AA2B5]">
              IEC 62443 · MITRE ATT&amp;CK for ICS · Explainable AI
            </span>
          </div>

          {tab === "overview" && (
            <OverviewPage
              status={status}
              scores={scores}
              incidents={incidents}
              devices={devices}
              wsConnected={wsConnected}
              streamPaused={streamPaused}
              onTogglePause={() => setStreamPaused((p) => !p)}
              onInspectIncident={(id) => {
                setSelectedIncidentId(id);
                setTab("incidents");
              }}
              onOpenIncidents={() => setTab("incidents")}
              onOpenZoneAssets={(zone) => {
                setAssetsZoneFilter(zone);
                setTab("assets");
              }}
            />
          )}
          {tab === "incidents" && (
            <IncidentsPage
              client={client}
              incidents={incidents}
              incidentTotal={incidentTotal}
              statusCounts={statusCounts}
              activeModel={status?.active_model ?? "gdn"}
              devices={devices}
              selectedId={selectedIncidentId}
              onSelect={setSelectedIncidentId}
              onRefresh={refreshCore}
            />
          )}
          {tab === "benchmarks" && <BenchmarksPage benchmark={benchmark} loading={benchmarkLoading} />}
          {tab === "assets" && (
            <AssetsPage
              client={client}
              devices={devices}
              incidents={incidents}
              syslog={syslog}
              suppressions={suppressions}
              calibrationMode={Boolean(status?.calibration_mode)}
              initialZoneFilter={assetsZoneFilter}
              onInspectIncident={(id) => {
                setSelectedIncidentId(id);
                setTab("incidents");
              }}
              onRefresh={refreshTabExtras}
            />
          )}
          {tab === "simulator" && (
            <SimulatorPage
              client={client}
              status={status}
              incidents={incidents}
              isAdmin={isAdminSession}
              onInspectIncident={(id) => {
                setSelectedIncidentId(id);
                setTab("incidents");
              }}
              onRefresh={refreshCore}
            />
          )}
          {tab === "settings" && (
            <SettingsPage
              client={client}
              status={status}
              auditLogs={auditLogs}
              suppressions={suppressions}
              isAdmin={isAdminSession}
              apiKey={apiKey}
              onApiKeyChange={setApiKey}
              onRefresh={async () => {
                await refreshCore();
                await refreshTabExtras();
              }}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
