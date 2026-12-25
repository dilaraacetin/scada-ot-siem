import {
  Activity,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  PanelLeftClose,
  Server,
  Settings,
  ShieldAlert,
} from "lucide-react";

import { ANALYST_API_KEY, DEFAULT_API_KEY } from "../../api/client";
import type { TabId } from "../../utils/urlState";

interface Props {
  activeTab: TabId;
  deviceCount: number;
  openIncidentCount: number;
  totalScores: number;
  wsConnected: boolean;
  streamPaused: boolean;
  isDemoKeyMode: boolean;
  isAdminSession: boolean;
  onSelectTab: (tab: TabId) => void;
  onApiKeyChange: (key: string) => void;
  onCollapse: () => void;
}

export function Sidebar({
  activeTab,
  deviceCount,
  openIncidentCount,
  totalScores,
  wsConnected,
  streamPaused,
  isDemoKeyMode,
  isAdminSession,
  onSelectTab,
  onApiKeyChange,
  onCollapse,
}: Props) {
  const navBtn = (active: boolean) =>
    `group flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-[13px] transition ${
      active
        ? "bg-white/[0.08] font-medium text-[#FAFAFA] ring-1 ring-inset ring-white/[0.14]"
        : "text-[#A1A1AA] hover:bg-white/[0.04] hover:text-[#FAFAFA]"
    }`;

  return (
    <aside className="flex w-60 shrink-0 flex-col justify-between border-r border-white/[0.08] bg-[#0C0C0F]">
      <div className="px-3 py-3.5">
        <div className="mb-5 flex items-center justify-between px-2">
          <button
            onClick={() => onSelectTab("overview")}
            className="flex items-center gap-2.5 text-left"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-white/15 bg-white/[0.06]">
              <Activity className="h-4 w-4 text-[#FAFAFA]" />
            </span>
            <div>
              <div className="text-[13px] font-semibold tracking-tight text-[#FAFAFA]">
                SCADA OT-SIEM
              </div>
              <div className="text-[10px] text-[#71717A]">IEC 62443 · XAI</div>
            </div>
          </button>
          <button
            onClick={onCollapse}
            className="rounded-md p-1.5 text-[#71717A] transition hover:bg-white/[0.05] hover:text-[#FAFAFA]"
            title="Collapse sidebar"
          >
            <PanelLeftClose className="h-4 w-4" />
          </button>
        </div>

        <nav className="space-y-5">
          <div>
            <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-[#52525B]">
              Monitor
            </div>
            <div className="space-y-0.5">
              <button
                onClick={() => onSelectTab("overview")}
                className={navBtn(activeTab === "overview")}
              >
                <span className="flex items-center gap-2.5">
                  <LayoutDashboard
                    className={`h-4 w-4 ${activeTab === "overview" ? "text-[#FAFAFA]" : "text-[#71717A]"}`}
                  />
                  Overview
                </span>
              </button>

              <button
                onClick={() => onSelectTab("incidents")}
                className={navBtn(activeTab === "incidents")}
              >
                <span className="flex items-center gap-2.5">
                  <ShieldAlert
                    className={`h-4 w-4 ${activeTab === "incidents" ? "text-[#FAFAFA]" : "text-[#71717A]"}`}
                  />
                  Incidents
                </span>
                {openIncidentCount > 0 && (
                  <span
                    title={`${openIncidentCount} untriaged Open incidents`}
                    className="rounded-md bg-[#EF4444]/18 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-[#FCA5A5]"
                  >
                    {openIncidentCount}
                  </span>
                )}
              </button>
            </div>
          </div>

          <div>
            <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-[#52525B]">
              Infrastructure
            </div>
            <div className="space-y-0.5">
              <button
                onClick={() => onSelectTab("infrastructure")}
                className={navBtn(activeTab === "infrastructure")}
              >
                <span className="flex items-center gap-2.5">
                  <Server
                    className={`h-4 w-4 ${activeTab === "infrastructure" ? "text-[#FAFAFA]" : "text-[#71717A]"}`}
                  />
                  OT Infrastructure
                </span>
                <span className="font-mono text-[11px] tabular-nums text-[#71717A]">
                  {deviceCount}
                </span>
              </button>
            </div>
          </div>

          <div>
            <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-[#52525B]">
              Operations
            </div>
            <div className="space-y-0.5">
              <button
                onClick={() => onSelectTab("lab")}
                className={navBtn(activeTab === "lab")}
              >
                <span className="flex items-center gap-2.5">
                  <FlaskConical
                    className={`h-4 w-4 ${activeTab === "lab" ? "text-[#FAFAFA]" : "text-[#71717A]"}`}
                  />
                  Detection Lab
                </span>
              </button>

              <button
                onClick={() => onSelectTab("settings")}
                className={navBtn(activeTab === "settings")}
              >
                <span className="flex items-center gap-2.5">
                  <Settings
                    className={`h-4 w-4 ${activeTab === "settings" ? "text-[#FAFAFA]" : "text-[#71717A]"}`}
                  />
                  Settings &amp; Audit
                </span>
              </button>
            </div>
          </div>
        </nav>
      </div>

      {/* Bottom Live Telemetry Footer + Role Switcher */}
      <div className="space-y-3 border-t border-white/[0.07] px-3 py-3">
        <div className="flex items-center justify-between px-1.5 text-[11px]">
          <span className="text-[#71717A]">
            {streamPaused ? "Stream Paused" : wsConnected ? "Telemetry Live" : "Polling"}
          </span>
          <div className="flex items-center gap-2">
            <span className="font-mono font-medium tabular-nums text-[#E4E4E7]">
              {totalScores.toLocaleString()} win
            </span>
            <span className="flex h-3 items-end gap-[2px]" aria-hidden="true">
              <span
                className={`w-[3px] rounded-xs ${wsConnected && !streamPaused ? "siem-pulse-bar h-3 bg-[#A1A1AA]" : "h-1.5 bg-[#3F3F46]"}`}
              />
              <span
                style={{ animationDelay: "0.25s" }}
                className={`w-[3px] rounded-xs ${wsConnected && !streamPaused ? "siem-pulse-bar h-2.5 bg-[#D4D4D8]" : "h-1.5 bg-[#3F3F46]"}`}
              />
              <span
                style={{ animationDelay: "0.5s" }}
                className={`w-[3px] rounded-xs ${wsConnected && !streamPaused ? "siem-pulse-bar h-2 bg-[#71717A]" : "h-1 bg-[#3F3F46]"}`}
              />
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-white/[0.07] bg-[#111114] p-2">
          {isDemoKeyMode ? (
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 px-0.5">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.06] font-mono text-[11px] font-semibold text-[#FAFAFA]">
                  {isAdminSession ? "AD" : "AN"}
                </span>
                <div className="min-w-0 leading-tight">
                  <div className="truncate text-[12px] font-medium text-[#FAFAFA]">
                    {isAdminSession ? "SOC Admin" : "SOC Analyst"}
                  </div>
                  <div className="text-[10px] text-[#71717A]">Demo RBAC Session</div>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-1 rounded-md bg-[#09090B] p-0.5 text-[11px]">
                <button
                  onClick={() => onApiKeyChange(DEFAULT_API_KEY)}
                  className={`rounded py-1 font-medium transition ${
                    isAdminSession
                      ? "bg-white/12 text-[#FAFAFA]"
                      : "text-[#71717A] hover:text-[#D4D4D8]"
                  }`}
                >
                  Admin
                </button>
                <button
                  onClick={() => onApiKeyChange(ANALYST_API_KEY)}
                  className={`rounded py-1 font-medium transition ${
                    !isAdminSession
                      ? "bg-white/12 text-[#FAFAFA]"
                      : "text-[#71717A] hover:text-[#D4D4D8]"
                  }`}
                >
                  Analyst
                </button>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 px-1 py-0.5 text-xs text-[#E4E4E7]">
              <KeyRound className="h-3.5 w-3.5 text-[#A1A1AA]" />
              <span>Custom API Key</span>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
