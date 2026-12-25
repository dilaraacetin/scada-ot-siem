import { useCallback, useEffect, useRef, useState } from "react";

import { ANALYST_API_KEY, DEFAULT_API_KEY } from "./api/client";
import { Sidebar } from "./components/layout/Sidebar";
import { CriticalAlertBanner, TopBar } from "./components/layout/TopBar";
import { useSiemData } from "./hooks/useSiemData";
import { AssetsPage } from "./pages/AssetsPage";
import { DetectionLabPage } from "./pages/DetectionLabPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SettingsPage } from "./pages/SettingsPage";
import {
  type RouteState,
  type TabId,
  buildSearchFromRoute,
  defaultSubTab,
  parseRouteFromSearch,
} from "./utils/urlState";

export function App() {
  const [route, setRoute] = useState<RouteState>(() =>
    parseRouteFromSearch(typeof window !== "undefined" ? window.location.search : "")
  );
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(true);
  const [bannerDismissed, setBannerDismissed] = useState<boolean>(false);
  const [streamPaused, setStreamPaused] = useState<boolean>(false);
  const [apiKey, setApiKey] = useState<string>(DEFAULT_API_KEY);
  const mainRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 });
  }, [route.tab, route.sub]);

  const navigate = useCallback((patch: Partial<RouteState>, replace = false) => {
    setRoute((prev) => {
      const nextTab: TabId = patch.tab ?? prev.tab;
      const nextSub =
        patch.sub !== undefined
          ? patch.sub
          : patch.tab && patch.tab !== prev.tab
            ? defaultSubTab(nextTab)
            : prev.sub;
      const next: RouteState = {
        tab: nextTab,
        sub: nextSub,
        incidentId: patch.incidentId !== undefined ? patch.incidentId : prev.incidentId,
        zone: patch.zone !== undefined ? patch.zone : prev.zone,
      };
      const search = buildSearchFromRoute(next);
      const nextUrl = `${window.location.pathname}${search}${window.location.hash}`;
      if (window.location.search !== search) {
        if (replace) window.history.replaceState(null, "", nextUrl);
        else window.history.pushState(null, "", nextUrl);
      }
      return next;
    });
  }, []);

  useEffect(() => {
    const onPopState = () => setRoute(parseRouteFromSearch(window.location.search));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const isDemoKeyMode = apiKey === DEFAULT_API_KEY || apiKey === ANALYST_API_KEY;
  const isAdminSession = apiKey !== ANALYST_API_KEY;

  const {
    client,
    status,
    scores,
    incidents,
    incidentTotal,
    statusCounts,
    devices,
    conduitPolicies,
    syslog,
    benchmark,
    benchmarkLoading,
    auditLogs,
    suppressions,
    wsConnected,
    error,
    refreshCore,
    refreshTabExtras,
  } = useSiemData(apiKey, route.tab, streamPaused, () => setBannerDismissed(false));

  const untriagedOpen = incidents.filter((i) => i.status === "OPEN");
  const topCriticalIncident = untriagedOpen.find((i) => i.severity === "CRITICAL") ?? null;

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#09090B] text-[#FAFAFA]">
      <CriticalAlertBanner
        incident={topCriticalIncident}
        dismissed={bannerDismissed}
        onInspect={(id) => navigate({ tab: "incidents", sub: "queue", incidentId: id })}
        onDismiss={() => setBannerDismissed(true)}
      />

      <div className="flex flex-1 overflow-hidden">
        {sidebarOpen && (
          <Sidebar
            activeTab={route.tab}
            deviceCount={devices.length}
            openIncidentCount={statusCounts.OPEN ?? untriagedOpen.length}
            totalScores={status?.total_scores ?? 0}
            wsConnected={wsConnected}
            streamPaused={streamPaused}
            isDemoKeyMode={isDemoKeyMode}
            isAdminSession={isAdminSession}
            onSelectTab={(tab) => navigate({ tab, zone: tab === "infrastructure" ? "ALL" : route.zone })}
            onApiKeyChange={setApiKey}
            onCollapse={() => setSidebarOpen(false)}
          />
        )}

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <TopBar
            sidebarOpen={sidebarOpen}
            error={error}
            status={status}
            devices={devices}
            incidents={incidents}
            onExpandSidebar={() => setSidebarOpen(true)}
            onSelectIncident={(id) => navigate({ tab: "incidents", sub: "queue", incidentId: id })}
            onSelectZone={(zone) => navigate({ tab: "infrastructure", sub: "inventory", zone })}
          />

          <main ref={mainRef} className="flex-1 overflow-y-auto px-6 py-5">
            <div className="mx-auto max-w-[1440px]">
              {route.tab === "overview" && (
                <OverviewPage
                  status={status}
                  scores={scores}
                  incidents={incidents}
                  devices={devices}
                  wsConnected={wsConnected}
                  streamPaused={streamPaused}
                  onTogglePause={() => setStreamPaused((p) => !p)}
                  onInspectIncident={(id) => navigate({ tab: "incidents", sub: "queue", incidentId: id })}
                  onOpenIncidents={() => navigate({ tab: "incidents", sub: "queue" })}
                  onOpenZoneAssets={(zone) => navigate({ tab: "infrastructure", sub: "inventory", zone })}
                />
              )}

              {route.tab === "incidents" && (
                <IncidentsPage
                  client={client}
                  incidents={incidents}
                  incidentTotal={incidentTotal}
                  statusCounts={statusCounts}
                  suppressions={suppressions}
                  activeModel={status?.active_model ?? "ensemble"}
                  devices={devices}
                  selectedId={route.incidentId}
                  activeSubTab={route.sub}
                  onSubTabChange={(sub) => navigate({ sub }, true)}
                  onSelect={(id) => navigate({ incidentId: id }, true)}
                  onRefresh={async () => {
                    await refreshCore();
                    await refreshTabExtras();
                  }}
                />
              )}

              {route.tab === "infrastructure" && (
                <AssetsPage
                  client={client}
                  devices={devices}
                  incidents={incidents}
                  syslog={syslog}
                  suppressions={suppressions}
                  conduitPolicies={conduitPolicies}
                  calibrationMode={Boolean(status?.calibration_mode)}
                  initialZoneFilter={route.zone}
                  activeSubTab={route.sub}
                  onSubTabChange={(sub) => navigate({ sub }, true)}
                  onZoneFilterChange={(zone) => navigate({ zone }, true)}
                  onInspectIncident={(id) => navigate({ tab: "incidents", sub: "queue", incidentId: id })}
                  onRefresh={refreshTabExtras}
                />
              )}

              {route.tab === "lab" && (
                <DetectionLabPage
                  client={client}
                  status={status}
                  incidents={incidents}
                  benchmark={benchmark}
                  benchmarkLoading={benchmarkLoading}
                  isAdmin={isAdminSession}
                  activeSubTab={route.sub}
                  onSubTabChange={(sub) => navigate({ sub }, true)}
                  onInspectIncident={(id) => navigate({ tab: "incidents", sub: "queue", incidentId: id })}
                  onRefresh={refreshCore}
                />
              )}

              {route.tab === "settings" && (
                <SettingsPage
                  client={client}
                  status={status}
                  auditLogs={auditLogs}
                  isAdmin={isAdminSession}
                  apiKey={apiKey}
                  activeSubTab={route.sub}
                  onSubTabChange={(sub) => navigate({ sub }, true)}
                  onApiKeyChange={setApiKey}
                  onRefresh={async () => {
                    await refreshCore();
                    await refreshTabExtras();
                  }}
                />
              )}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}

export default App;
