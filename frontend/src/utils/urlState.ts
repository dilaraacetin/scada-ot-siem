export type TabId = "overview" | "incidents" | "infrastructure" | "lab" | "settings";

export const VALID_TABS: readonly TabId[] = [
  "overview",
  "incidents",
  "infrastructure",
  "lab",
  "settings",
] as const;

export interface RouteState {
  tab: TabId;
  sub: string;
  incidentId: number | null;
  zone: string;
}

const DEFAULT_SUB_BY_TAB: Record<TabId, string> = {
  overview: "",
  incidents: "queue",
  infrastructure: "inventory",
  lab: "benchmarks",
  settings: "engine",
};

export function isValidTab(value: string | null): value is TabId {
  return value !== null && (VALID_TABS as readonly string[]).includes(value);
}

export function defaultSubTab(tab: TabId): string {
  return DEFAULT_SUB_BY_TAB[tab];
}

export function parseRouteFromSearch(search: string): RouteState {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const rawSub = params.get("sub") ?? "";

  // Backward compatibility for legacy URLs (?tab=assets|benchmarks|simulator)
  let tab: TabId = "overview";
  let sub = "";
  if (rawTab === "assets") {
    tab = "infrastructure";
    sub = rawSub || "inventory";
  } else if (rawTab === "benchmarks") {
    tab = "lab";
    sub = rawSub || "benchmarks";
  } else if (rawTab === "simulator") {
    tab = "lab";
    sub = rawSub || "simulator";
  } else if (isValidTab(rawTab)) {
    tab = rawTab;
    sub = rawSub || DEFAULT_SUB_BY_TAB[tab];
  }

  const rawInc = params.get("incident");
  const parsedInc = rawInc ? Number(rawInc) : Number.NaN;
  const incidentId = Number.isInteger(parsedInc) && parsedInc > 0 ? parsedInc : null;

  const zone = params.get("zone") || "ALL";
  return { tab, sub, incidentId, zone };
}

export function buildSearchFromRoute(state: RouteState): string {
  const params = new URLSearchParams();
  if (state.tab !== "overview") {
    params.set("tab", state.tab);
  }
  const defSub = DEFAULT_SUB_BY_TAB[state.tab];
  if (state.sub && state.sub !== defSub) {
    params.set("sub", state.sub);
  }
  if (state.tab === "incidents" && state.incidentId !== null) {
    params.set("incident", String(state.incidentId));
  }
  if (state.tab === "infrastructure" && state.zone && state.zone !== "ALL") {
    params.set("zone", state.zone);
  }
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}
