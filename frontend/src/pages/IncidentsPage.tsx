import {
  ArrowRight,
  Check,
  CheckCheck,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  FlaskConical,
  GitBranch,
  List,
  MessageSquarePlus,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { SiemApiClient, severityBadgeClass } from "../api/client";
import type { DeviceRecord, IncidentRecord, IncidentStatus, ModelName, Severity } from "../api/types";
import { XaiPanel } from "../components/XaiPanel";
import {
  formatDateTimeCompact,
  formatDuration,
  formatHits,
  formatRelativeTime,
  formatShortTime,
  formatStatusLabel,
  formatTimestamp,
  isFutureTimestamp,
  parseUtcIso,
} from "../utils/format";
import {
  type ActionPriority,
  TACTIC_KILLCHAIN_ORDER,
  actionPriorityBadgeClass,
  computeActionPriority,
  formatZoneShort,
  getRecommendedActions,
} from "../utils/otGlossary";

interface Props {
  client: SiemApiClient;
  incidents: IncidentRecord[];
  incidentTotal: number;
  statusCounts: Record<string, number>;
  activeModel: ModelName;
  devices: DeviceRecord[];
  selectedId: number | null;
  onSelect: (id: number | null) => void;
  onRefresh: () => Promise<void>;
}

interface UndoBatch {
  label: string;
  restoreMap: Record<number, IncidentStatus>;
  ids: number[];
}

interface AssetCaseGroup {
  key: string;
  deviceId: number | null;
  deviceName: string;
  zone: string;
  criticality: string;
  highestSeverity: Severity;
  priority: ActionPriority;
  riskScore: number;
  incidents: IncidentRecord[];
  chronologicalStages: IncidentRecord[];
  totalHits: number;
  firstSeen: string;
  lastSeen: string;
  openCount: number;
  hasSimulated: boolean;
}

const STATUS_FILTERS = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE", "ALL"] as const;
const SEVERITY_FILTERS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const CRITICALITY_BONUS: Record<string, number> = { critical: 60, high: 35, medium: 15, low: 0 };
const CLOSURE_PRESETS = [
  "Confirmed benign operational baseline",
  "Scheduled OT maintenance window",
  "Controlled simulation drill verified",
  "Duplicate alert already investigated",
];

function computeRiskPriority(inc: IncidentRecord, deviceCriticality: string): number {
  const sevWeight = (SEVERITY_RANK[inc.severity] ?? 1) * 100;
  const critBonus = CRITICALITY_BONUS[deviceCriticality.toLowerCase()] ?? 15;
  const statusBonus = inc.status === "OPEN" ? 25 : inc.status === "INVESTIGATING" ? 15 : 0;
  return sevWeight + critBonus + statusBonus;
}

export function IncidentsPage({
  client,
  incidents,
  incidentTotal,
  statusCounts,
  activeModel,
  devices,
  selectedId,
  onSelect,
  onRefresh,
}: Props) {
  const [filter, setFilter] = useState<string>("OPEN");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [sortMode, setSortMode] = useState<"risk" | "newest">("risk");
  // Default to Attack Chains so recurring alerts on one PLC collapse into prioritized cases
  const [viewMode, setViewMode] = useState<"individual" | "chains">("chains");
  const [expandedChainKey, setExpandedChainKey] = useState<string | null>(null);
  const [search, setSearch] = useState<string>("");

  const [notes, setNotes] = useState<string>("");
  const [showNoteBox, setShowNoteBox] = useState<boolean>(false);
  const noteInputRef = useRef<HTMLTextAreaElement | null>(null);
  // Default OFF so an accidental False Positive click never silently hides critical alerts for 60m
  const [suppressOnFp, setSuppressOnFp] = useState<boolean>(false);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [feedback, setFeedback] = useState<string>("");

  // Safe explicit selection + confirmation modal + undo state
  const [checkedIds, setCheckedIds] = useState<Set<number>>(new Set());
  const [bulkModalOpen, setBulkModalOpen] = useState<boolean>(false);
  const [bulkReason, setBulkReason] = useState<string>("");
  const [undoBatch, setUndoBatch] = useState<UndoBatch | null>(null);
  // Interactive playbook step completion per incident id
  const [playbookChecks, setPlaybookChecks] = useState<Record<number, number[]>>({});

  const deviceById = useMemo(() => {
    const map = new Map<number, DeviceRecord>();
    for (const d of devices) map.set(d.id, d);
    return map;
  }, [devices]);

  // If user jumps straight to a specific incident (e.g. from alert banner), make sure filter shows it
  useEffect(() => {
    if (selectedId === null) return;
    const match = incidents.find((i) => i.id === selectedId);
    if (match && filter !== "ALL" && match.status !== filter) {
      setFilter(match.status);
    }
  }, [selectedId, incidents, filter]);

  // Prune selections that no longer exist in current incident list
  useEffect(() => {
    const valid = new Set(incidents.map((i) => i.id));
    setCheckedIds((prev) => {
      let changed = false;
      const next = new Set<number>();
      for (const id of prev) {
        if (valid.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [incidents]);

  const counts = useMemo(() => {
    const local: Record<string, number> = {
      ALL: incidents.length,
      OPEN: 0,
      INVESTIGATING: 0,
      RESOLVED: 0,
      FALSE_POSITIVE: 0,
    };
    for (const inc of incidents) {
      local[inc.status] = (local[inc.status] ?? 0) + 1;
    }
    return {
      ALL: statusCounts.ALL ?? local.ALL,
      OPEN: statusCounts.OPEN ?? local.OPEN,
      INVESTIGATING: statusCounts.INVESTIGATING ?? local.INVESTIGATING,
      RESOLVED: statusCounts.RESOLVED ?? local.RESOLVED,
      FALSE_POSITIVE: statusCounts.FALSE_POSITIVE ?? local.FALSE_POSITIVE,
    };
  }, [incidents, statusCounts]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = incidents.filter((i) => {
      if (filter !== "ALL" && i.status !== filter) return false;
      if (severityFilter !== "ALL" && i.severity !== severityFilter) return false;
      if (!q) return true;
      const zoneShort = formatZoneShort(i.affected_zone);
      const hay = `${i.id} ${i.attack_type} ${i.affected_device_name} ${i.affected_zone} ${zoneShort} ${i.mitre_id} ${i.mitre_name} ${i.protocol} ${i.is_simulated ? "simulated" : ""}`.toLowerCase();
      return hay.includes(q);
    });

    return [...list].sort((a, b) => {
      if (sortMode === "risk") {
        const critA = a.affected_device_id ? deviceById.get(a.affected_device_id)?.criticality ?? "medium" : "medium";
        const critB = b.affected_device_id ? deviceById.get(b.affected_device_id)?.criticality ?? "medium" : "medium";
        const diff = computeRiskPriority(b, critB) - computeRiskPriority(a, critA);
        if (diff !== 0) return diff;
      }
      const ta = parseUtcIso(a.last_seen)?.getTime() ?? 0;
      const tb = parseUtcIso(b.last_seen)?.getTime() ?? 0;
      return tb - ta || b.id - a.id;
    });
  }, [incidents, filter, severityFilter, search, sortMode, deviceById]);

  // Group filtered incidents by affected OT asset into Attack Chain cases
  const assetChains = useMemo<AssetCaseGroup[]>(() => {
    const buckets = new Map<string, IncidentRecord[]>();
    for (const inc of filtered) {
      const key =
        inc.affected_device_id !== null
          ? `dev:${inc.affected_device_id}`
          : `name:${inc.affected_device_name || "Unknown"}`;
      const arr = buckets.get(key) ?? [];
      arr.push(inc);
      buckets.set(key, arr);
    }

    const groups: AssetCaseGroup[] = [];
    for (const [key, items] of buckets.entries()) {
      const lead = items[0];
      const dev = lead.affected_device_id ? deviceById.get(lead.affected_device_id) : undefined;
      const criticality = dev?.criticality ?? "medium";

      let highestSeverity: Severity = "LOW";
      let maxRisk = 0;
      let totalHits = 0;
      let openCount = 0;
      let hasSimulated = false;
      let firstSeen = items[0].first_seen;
      let lastSeen = items[0].last_seen;

      for (const it of items) {
        if ((SEVERITY_RANK[it.severity] ?? 0) > (SEVERITY_RANK[highestSeverity] ?? 0)) {
          highestSeverity = it.severity;
        }
        maxRisk = Math.max(maxRisk, computeRiskPriority(it, criticality));
        totalHits += it.hit_count;
        if (it.status === "OPEN") openCount += 1;
        if (it.is_simulated) hasSimulated = true;
        if ((parseUtcIso(it.first_seen)?.getTime() ?? 0) < (parseUtcIso(firstSeen)?.getTime() ?? 0)) {
          firstSeen = it.first_seen;
        }
        if ((parseUtcIso(it.last_seen)?.getTime() ?? 0) > (parseUtcIso(lastSeen)?.getTime() ?? 0)) {
          lastSeen = it.last_seen;
        }
      }

      // Chronological + kill-chain stage order
      const chronologicalStages = [...items].sort((a, b) => {
        const ta = parseUtcIso(a.first_seen)?.getTime() ?? 0;
        const tb = parseUtcIso(b.first_seen)?.getTime() ?? 0;
        if (ta !== tb) return ta - tb;
        const oa = TACTIC_KILLCHAIN_ORDER[a.mitre_tactic] ?? 99;
        const ob = TACTIC_KILLCHAIN_ORDER[b.mitre_tactic] ?? 99;
        return oa - ob;
      });

      groups.push({
        key,
        deviceId: lead.affected_device_id,
        deviceName: lead.affected_device_name || "Unknown Asset",
        zone: lead.affected_zone || dev?.zone || "",
        criticality,
        highestSeverity,
        priority: computeActionPriority(highestSeverity, criticality, dev?.critical_cve_count ?? 0),
        riskScore: maxRisk,
        incidents: items,
        chronologicalStages,
        totalHits,
        firstSeen,
        lastSeen,
        openCount,
        hasSimulated,
      });
    }

    return groups.sort((a, b) => {
      if (sortMode === "risk" && b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
      const ta = parseUtcIso(a.lastSeen)?.getTime() ?? 0;
      const tb = parseUtcIso(b.lastSeen)?.getTime() ?? 0;
      return tb - ta;
    });
  }, [filtered, deviceById, sortMode]);

  const selected = filtered.find((i) => i.id === selectedId) ?? filtered[0] ?? null;

  // All incidents sharing the selected asset (to show related kill-chain timeline right inside the detail pane)
  const relatedAssetIncidents = useMemo(() => {
    if (!selected) return [];
    const matches = incidents.filter((i) =>
      selected.affected_device_id !== null
        ? i.affected_device_id === selected.affected_device_id
        : i.affected_device_name === selected.affected_device_name
    );
    return [...matches].sort((a, b) => {
      const ta = parseUtcIso(a.first_seen)?.getTime() ?? 0;
      const tb = parseUtcIso(b.first_seen)?.getTime() ?? 0;
      return ta - tb;
    });
  }, [incidents, selected]);

  useEffect(() => {
    setNotes(selected?.analyst_notes ?? "");
    setShowNoteBox(Boolean(selected?.analyst_notes));
    setFeedback("");
  }, [selected?.id, selected?.analyst_notes]);

  // Keyboard navigation (j/k or ArrowDown/ArrowUp) when not typing in an input
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || bulkModalOpen) return;
      if (!filtered.length) return;
      const idx = filtered.findIndex((i) => i.id === selected?.id);
      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const next = filtered[Math.min(filtered.length - 1, Math.max(0, idx + 1))];
        if (next) onSelect(next.id);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const prev = filtered[Math.max(0, idx - 1)];
        if (prev) onSelect(prev.id);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [filtered, selected?.id, onSelect, bulkModalOpen]);

  const visibleActionableIds = useMemo(
    () => filtered.filter((i) => i.status === "OPEN" || i.status === "INVESTIGATING").map((i) => i.id),
    [filtered]
  );

  const selectedActionableIds = useMemo(
    () => visibleActionableIds.filter((id) => checkedIds.has(id)),
    [visibleActionableIds, checkedIds]
  );

  const allVisibleSelected =
    visibleActionableIds.length > 0 && selectedActionableIds.length === visibleActionableIds.length;

  function toggleRowCheck(id: number) {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAllVisible() {
    if (allVisibleSelected) {
      setCheckedIds((prev) => {
        const next = new Set(prev);
        for (const id of visibleActionableIds) next.delete(id);
        return next;
      });
    } else {
      setCheckedIds((prev) => {
        const next = new Set(prev);
        for (const id of visibleActionableIds) next.add(id);
        return next;
      });
    }
  }

  async function handleTriage(nextStatus: IncidentStatus) {
    if (!selected) return;
    setBusy(true);
    setFeedback("");
    const prevStatus = selected.status;
    try {
      const suppressMin = nextStatus === "FALSE_POSITIVE" && suppressOnFp ? 60 : 0;
      await client.triageIncident(selected.id, nextStatus, notes, suppressMin);
      await onRefresh();
      if (nextStatus === "RESOLVED" || nextStatus === "FALSE_POSITIVE") {
        setUndoBatch({
          label: `Incident #${selected.id} marked ${formatStatusLabel(nextStatus)}`,
          ids: [selected.id],
          restoreMap: { [selected.id]: prevStatus },
        });
      }
      setFeedback(
        suppressMin > 0
          ? `Incident #${selected.id} marked False Positive and similar alerts suppressed for 60m.`
          : `Incident #${selected.id} moved to ${formatStatusLabel(nextStatus)}.`
      );
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to update incident");
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveNoteOnly() {
    if (!selected) return;
    setBusy(true);
    setFeedback("");
    try {
      await client.triageIncident(selected.id, undefined, notes, 0);
      await onRefresh();
      setFeedback(`Saved investigation note on #${selected.id}.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to save note");
    } finally {
      setBusy(false);
    }
  }

  async function confirmBulkResolve() {
    if (!selectedActionableIds.length || !bulkReason.trim()) return;
    setBusy(true);
    setFeedback("");
    try {
      const res = await client.bulkTriageIncidents(selectedActionableIds, "RESOLVED", bulkReason.trim());
      const restoreMap: Record<number, IncidentStatus> = {};
      for (const [k, v] of Object.entries(res.previous_statuses ?? {})) {
        restoreMap[Number(k)] = v;
      }
      const restoredIds = Object.keys(restoreMap).map(Number);
      if (restoredIds.length > 0) {
        setUndoBatch({
          label: `${res.updated} incident${res.updated === 1 ? "" : "s"} resolved (${bulkReason.trim()})`,
          ids: restoredIds,
          restoreMap,
        });
      }
      setCheckedIds(new Set());
      setBulkModalOpen(false);
      setBulkReason("");
      await onRefresh();
      setFeedback(`Resolved ${res.updated} selected incident${res.updated === 1 ? "" : "s"}.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Bulk triage failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleUndo() {
    if (!undoBatch) return;
    setBusy(true);
    setFeedback("");
    try {
      const res = await client.bulkTriageIncidents(undoBatch.ids, "OPEN", "Reverted via Undo", {
        undo: true,
        restoreMap: undoBatch.restoreMap,
      });
      setUndoBatch(null);
      await onRefresh();
      setFeedback(`Restored ${res.updated} incident${res.updated === 1 ? "" : "s"} to previous status.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Undo failed");
    } finally {
      setBusy(false);
    }
  }

  function handleCopyCef() {
    if (!selected?.cef) return;
    navigator.clipboard?.writeText(selected.cef);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  const selectedDevice = selected?.affected_device_id ? deviceById.get(selected.affected_device_id) : undefined;
  const selectedPriority: ActionPriority = selected
    ? computeActionPriority(
        selected.severity,
        selectedDevice?.criticality ?? "medium",
        selectedDevice?.critical_cve_count ?? 0
      )
    : "MONITOR";
  const selectedAdvisories = selectedDevice?.advisories ?? [];
  const selectedDetectionSource = selected?.detection_source ?? selected?.xai.detection_source ?? "ML";
  const detectionSourceLabel: Record<string, { text: string; cls: string }> = {
    HYBRID: {
      text: "Hybrid: Rule + ML",
      cls: "border-[#22C55E]/40 bg-[#22C55E]/12 text-[#86EFAC]",
    },
    CONDUIT: {
      text: "IEC 62443 Conduit Violation",
      cls: "border-[#F9103A]/50 bg-[#F9103A]/15 text-[#FFD6DE]",
    },
    RULE: {
      text: "Signature Rule",
      cls: "border-[#EAB308]/40 bg-[#EAB308]/12 text-[#FEF08A]",
    },
    ML: {
      text: "ML Anomaly",
      cls: "border-[#38BDF8]/40 bg-[#38BDF8]/12 text-[#E0F2FE]",
    },
  };
  const sourceBadge = detectionSourceLabel[selectedDetectionSource] ?? detectionSourceLabel.ML;
  const playbookSteps = selected
    ? getRecommendedActions(selected.mitre_id, selected.xai.mitre?.recommended_actions)
    : [];
  const completedSteps = selected ? (playbookChecks[selected.id] ?? []) : [];

  function togglePlaybookStep(incId: number, idx: number) {
    setPlaybookChecks((prev) => {
      const cur = prev[incId] ?? [];
      const next = cur.includes(idx) ? cur.filter((x) => x !== idx) : [...cur, idx].sort((a, b) => a - b);
      return { ...prev, [incId]: next };
    });
  }

  function appendPlaybookToNote() {
    if (!selected || completedSteps.length === 0) return;
    const summary = completedSteps.map((i) => `[x] ${playbookSteps[i]}`).join("\n");
    setNotes((prev) => (prev.trim() ? `${prev.trim()}\n${summary}` : summary));
    setShowNoteBox(true);
    setFeedback(`Added ${completedSteps.length} completed playbook step(s) to draft note.`);
  }

  return (
    <div className="space-y-4">
      {/* Undo Banner */}
      {undoBatch && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#FFEBB9]/35 bg-[#FFEBB9]/10 px-4 py-2.5 text-xs text-[#FFEBB9]">
          <span>{undoBatch.label}</span>
          <div className="flex items-center gap-2">
            <button
              disabled={busy}
              onClick={handleUndo}
              className="inline-flex items-center gap-1 rounded-lg border border-[#FFEBB9]/50 bg-[#FFEBB9]/15 px-3 py-1 font-semibold text-[#FFEBB9] transition hover:bg-[#FFEBB9]/25 disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Undo
            </button>
            <button
              onClick={() => setUndoBatch(null)}
              aria-label="Dismiss undo"
              className="rounded p-1 text-[#FFEBB9]/75 hover:text-[#FFEBB9]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Filter + Search + Sort + Safe Bulk Actions Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {STATUS_FILTERS.map((st) => (
            <button
              key={st}
              onClick={() => setFilter(st)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                filter === st
                  ? "border-[#38BDF8]/55 bg-[#38BDF8]/15 text-[#E0F2FE]"
                  : "border-white/10 bg-[#101219] text-[#A3ABBD] hover:border-white/20 hover:text-[#F4F6FA]"
              }`}
            >
              {formatStatusLabel(st)}{" "}
              <span className="ml-1 font-mono text-[10px] opacity-85">({counts[st] ?? 0})</span>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#8E96AA]" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search device, zone, MITRE..."
              className="w-64 rounded-lg border border-white/12 bg-[#0D1017] py-1.5 pl-8 pr-3 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#38BDF8] focus:outline-none"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-white/12 bg-[#0D1017] px-2.5 py-1.5 text-xs text-[#E4E8F0] focus:border-[#F96246] focus:outline-none"
          >
            {SEVERITY_FILTERS.map((s) => (
              <option key={s} value={s}>
                {s === "ALL" ? "All Severities" : s}
              </option>
            ))}
          </select>

          <select
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as "risk" | "newest")}
            aria-label="Sort incidents"
            className="rounded-lg border border-white/12 bg-[#0D1017] px-2.5 py-1.5 text-xs text-[#E4E8F0] focus:border-[#F96246] focus:outline-none"
          >
            <option value="risk">Sort: Risk Priority</option>
            <option value="newest">Sort: Newest First</option>
          </select>

          <button
            disabled={busy || selectedActionableIds.length === 0}
            onClick={() => setBulkModalOpen(true)}
            title={
              selectedActionableIds.length === 0
                ? "Select one or more Open/Investigating incidents using checkboxes first"
                : `Resolve ${selectedActionableIds.length} selected incidents with a closure reason`
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/12 bg-white/5 px-3 py-1.5 text-xs font-medium text-[#FFEBB9] transition hover:border-[#F96246]/50 hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <CheckCheck className="h-3.5 w-3.5" />
            Resolve Selected ({selectedActionableIds.length})
          </button>
        </div>
      </div>

      {incidentTotal > incidents.length && (
        <div className="rounded-lg border border-white/10 bg-[#10131C] px-3.5 py-2 text-xs text-[#A3ABBD]">
          Showing latest <span className="font-mono font-semibold text-[#F4F6FA]">{incidents.length}</span> of{" "}
          <span className="font-mono font-semibold text-[#F4F6FA]">{incidentTotal}</span> total recorded incidents (status tab totals reflect all {incidentTotal} database records).
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Left Queue Panel */}
        <div className="siem-card p-4 xl:col-span-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h3 className="text-[14px] font-medium text-[#F4F6FA]">
                {viewMode === "chains"
                  ? `Asset Cases (${assetChains.length})`
                  : `Incident Queue (${filtered.length})`}
              </h3>
              <span className="hidden font-mono text-[10px] text-[#8E96AA] sm:inline" title="Use J/K or Up/Down arrows">
                ↑/↓
              </span>
            </div>

            <div className="flex items-center gap-2">
              <div className="inline-flex rounded-lg border border-white/10 bg-[#0A0C12] p-0.5 text-[11px]">
                <button
                  onClick={() => setViewMode("individual")}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                    viewMode === "individual"
                      ? "bg-[#38BDF8]/20 text-[#E0F2FE]"
                      : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                  }`}
                >
                  <List className="h-3 w-3" />
                  Individual
                </button>
                <button
                  onClick={() => setViewMode("chains")}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                    viewMode === "chains"
                      ? "bg-[#38BDF8]/20 text-[#E0F2FE]"
                      : "text-[#9AA2B5] hover:text-[#F4F6FA]"
                  }`}
                >
                  <GitBranch className="h-3 w-3" />
                  Attack Chains
                </button>
              </div>
            </div>
          </div>

          {viewMode === "individual" && visibleActionableIds.length > 0 && (
            <div className="mb-2.5 flex items-center justify-between border-b border-white/6 pb-2 text-[11px] text-[#A3ABBD]">
              <label className="inline-flex cursor-pointer items-center gap-1.5 hover:text-[#F4F6FA]">
                <input
                  type="checkbox"
                  checked={allVisibleSelected}
                  onChange={toggleSelectAllVisible}
                  className="accent-[#38BDF8]"
                />
                Select all actionable ({visibleActionableIds.length})
              </label>
              <span className="text-[10px] text-[#8E96AA]">
                {sortMode === "risk" ? "Ordered by Severity + Asset Criticality" : "Ordered by Most Recent"}
              </span>
            </div>
          )}

          {filtered.length === 0 ? (
            <p className="text-sm text-[#A3ABBD]">No incidents match the current filters.</p>
          ) : viewMode === "chains" ? (
            <div className="max-h-[680px] space-y-2.5 overflow-y-auto pr-1">
              {assetChains.map((group) => {
                const isExpanded =
                  expandedChainKey === group.key ||
                  group.incidents.some((i) => i.id === selected?.id);
                // Deduplicate consecutive attack types for clean kill-chain preview
                const uniqueChain: IncidentRecord[] = [];
                for (const st of group.chronologicalStages) {
                  if (
                    uniqueChain.length === 0 ||
                    uniqueChain[uniqueChain.length - 1].attack_type !== st.attack_type
                  ) {
                    uniqueChain.push(st);
                  }
                }

                return (
                  <div
                    key={group.key}
                    className={`rounded-xl border transition ${
                      group.incidents.some((i) => i.id === selected?.id)
                        ? "border-[#38BDF8]/60 bg-[#12151F]"
                        : "border-white/8 bg-[#0D1017]"
                    }`}
                  >
                    <button
                      onClick={() => {
                        setExpandedChainKey(expandedChainKey === group.key ? null : group.key);
                        onSelect(group.incidents[0].id);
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
                        Zone: {formatZoneShort(group.zone)} · Span:{" "}
                        {formatDuration(group.firstSeen, group.lastSeen)}
                      </div>

                      {/* Kill Chain Stage Pills */}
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
                            onClick={() => onSelect(inc.id)}
                            className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition ${
                              selected?.id === inc.id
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
          ) : (
            <div className="max-h-[680px] space-y-2 overflow-y-auto pr-1">
              {filtered.map((inc) => {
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
                    onClick={() => onSelect(inc.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelect(inc.id);
                      }
                    }}
                    className={`w-full cursor-pointer rounded-xl border p-3.5 text-left transition ${
                      selected?.id === inc.id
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
                            onChange={() => toggleRowCheck(inc.id)}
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
                      {filter === "ALL" && (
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
          )}
        </div>

        {/* Right Incident Detail Panel */}
        <div className="siem-card p-5 xl:col-span-7">
          {!selected ? (
            <div className="flex h-64 items-center justify-center text-sm text-[#A3ABBD]">
              Select an incident to inspect XAI attribution and perform SOC triage.
            </div>
          ) : (
            <div className="space-y-4">
              {/* Header + Metadata */}
              <div className="border-b border-white/8 pb-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold tracking-wide ${actionPriorityBadgeClass(selectedPriority)}`}
                  >
                    {selectedPriority}
                  </span>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${severityBadgeClass(selected.severity)}`}
                  >
                    {selected.severity}
                  </span>
                  <span className="rounded-md border border-white/12 bg-white/5 px-2 py-0.5 font-mono text-xs text-[#E4E8F0]">
                    {formatStatusLabel(selected.status)}
                  </span>
                  <span className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${sourceBadge.cls}`}>
                    {sourceBadge.text}
                  </span>
                  {selected.is_simulated && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-[#A855F7]/50 bg-[#A855F7]/15 px-2.5 py-0.5 text-xs font-semibold text-[#E9D5FF]">
                      <FlaskConical className="h-3 w-3" />
                      SIMULATED DRILL
                    </span>
                  )}
                  {selected.model.toLowerCase() !== activeModel.toLowerCase() && (
                    <span className="rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/12 px-2 py-0.5 font-mono text-[11px] text-[#E0F2FE]">
                      Historical · {selected.model.toUpperCase()} (Active: {activeModel.toUpperCase()})
                    </span>
                  )}
                  <span className="font-mono text-xs text-[#FFEBB9]">
                    MITRE {selected.mitre_id} · {selected.mitre_name} ({selected.mitre_tactic})
                  </span>
                </div>

                <h3 className="mt-2 text-lg font-semibold text-[#F4F6FA]">
                  #{selected.id} · {selected.attack_type}
                </h3>

                <p className="mt-1 text-xs text-[#A3ABBD]">
                  Asset: <span className="font-medium text-[#F4F6FA]">{selected.affected_device_name || "Unknown"}</span>
                  {selectedDevice ? (
                    <span className="ml-1 font-mono text-[#FFEBB9]">({selectedDevice.ip_address})</span>
                  ) : null}
                  {" · "}Zone: <span className="text-[#E4E8F0]">{formatZoneShort(selected.affected_zone)}</span>
                  {" · "}Model: <span className="font-mono text-[#E4E8F0]">{selected.model.toUpperCase()}</span>
                  {" · "}
                  {formatHits(selected.hit_count, "correlated hit")}
                </p>

                <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-white/8 bg-[#0C0E15] px-3 py-1.5 font-mono text-[11px] text-[#A3ABBD]">
                  <span>
                    First seen: <span className="text-[#E4E8F0]">{formatTimestamp(selected.first_seen)}</span>
                  </span>
                  <span>
                    Last seen: <span className="text-[#E4E8F0]">{formatTimestamp(selected.last_seen)}</span> (
                    {formatRelativeTime(selected.last_seen)})
                  </span>
                  <span>
                    Duration:{" "}
                    <span className="text-[#FFEBB9]">{formatDuration(selected.first_seen, selected.last_seen)}</span>
                  </span>
                </div>

                {/* Unpatched Vendor Firmware / CVE Context (elevates priority to NOW) */}
                {selectedAdvisories.length > 0 && selectedDevice && (
                  <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#F96246]/35 bg-[#F96246]/10 px-3 py-2 text-xs text-[#FFEBB9]">
                    <div>
                      <span className="font-semibold text-[#F4F6FA]">
                        Unpatched Firmware ({selectedDevice.vendor} {selectedDevice.firmware_version}):
                      </span>{" "}
                      <span className="font-mono text-[#FFD6DE]">
                        {selectedAdvisories[0].cve_id} ({selectedAdvisories[0].advisory_id} · CVSS{" "}
                        {selectedAdvisories[0].cvss.toFixed(1)})
                      </span>{" "}
                      — {selectedAdvisories[0].title}
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-[#86EFAC]">
                      Fix: {selectedAdvisories[0].fixed_in}
                      {selectedAdvisories.length > 1 ? ` (+${selectedAdvisories.length - 1} more)` : ""}
                    </span>
                  </div>
                )}

                {/* Always-Visible Primary Analyst Action Bar */}
                <div className="mt-3.5 space-y-2.5 rounded-xl border border-white/10 bg-[#0D1018] p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        disabled={busy}
                        onClick={() => handleTriage("INVESTIGATING")}
                        className="rounded-lg bg-[#38BDF8] px-3.5 py-1.5 text-xs font-semibold text-[#090B11] transition hover:brightness-110 disabled:opacity-45"
                      >
                        Investigate
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => handleTriage("RESOLVED")}
                        className="rounded-lg border border-[#22C55E]/45 bg-[#22C55E]/14 px-3 py-1.5 text-xs font-semibold text-[#D8F5E3] transition hover:bg-[#22C55E]/25 disabled:opacity-45"
                      >
                        Resolve
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => handleTriage("FALSE_POSITIVE")}
                        className="rounded-lg border border-white/15 bg-white/6 px-3 py-1.5 text-xs font-semibold text-[#E4E8F0] transition hover:border-white/30 hover:bg-white/12 disabled:opacity-45"
                      >
                        False Positive
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowNoteBox((v) => !v);
                          setTimeout(() => noteInputRef.current?.focus(), 40);
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-white/12 px-2.5 py-1.5 text-xs font-medium text-[#C5CBD8] transition hover:border-[#FFEBB9]/40 hover:text-[#F4F6FA]"
                      >
                        <MessageSquarePlus className="h-3.5 w-3.5" />
                        {showNoteBox ? "Hide Note" : "Add Note"}
                      </button>
                    </div>

                    <button
                      onClick={handleCopyCef}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/12 px-2.5 py-1.5 text-xs text-[#D6DBE6] hover:border-[#F96246]"
                    >
                      {copied ? <Check className="h-3.5 w-3.5 text-[#FFEBB9]" /> : <Copy className="h-3.5 w-3.5" />}
                      {copied ? "CEF Copied" : "Copy CEF"}
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#A3ABBD]">
                    <label className="inline-flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={suppressOnFp}
                        onChange={(e) => setSuppressOnFp(e.target.checked)}
                        className="accent-[#38BDF8]"
                      />
                      Opt-in: auto-suppress similar alerts for 60m when marked False Positive
                    </label>
                    {feedback && <span className="font-medium text-[#FFEBB9]">{feedback}</span>}
                  </div>

                  {showNoteBox && (
                    <div className="flex flex-col gap-2 pt-1 sm:flex-row">
                      <textarea
                        ref={noteInputRef}
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        rows={2}
                        placeholder="Add analyst investigation note (logged to immutable audit trail)..."
                        className="flex-1 rounded-lg border border-white/12 bg-[#090B11] p-2 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
                      />
                      <button
                        disabled={busy}
                        onClick={handleSaveNoteOnly}
                        className="shrink-0 self-end rounded-lg border border-white/15 bg-white/8 px-3 py-1.5 text-xs font-semibold text-[#F4F6FA] hover:border-[#FFEBB9]/50 disabled:opacity-45"
                      >
                        Save Note
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {/* Related Asset Attack Chain Strip (when this asset has multiple incidents) */}
              {relatedAssetIncidents.length > 1 && (
                <div className="siem-card-soft p-3.5">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#FFEBB9]">
                      <GitBranch className="h-3.5 w-3.5 text-[#F96246]" />
                      Asset Timeline ({relatedAssetIncidents.length} incidents on {selected.affected_device_name})
                    </span>
                    <span className="text-[11px] text-[#9AA2B5]">Click any stage to jump</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {relatedAssetIncidents.slice(-6).map((item, idx) => (
                      <span key={item.id} className="inline-flex items-center gap-1.5">
                        {idx > 0 && <ArrowRight className="h-3 w-3 text-[#8E96AA]" />}
                        <button
                          onClick={() => onSelect(item.id)}
                          className={`rounded-lg border px-2 py-1 text-left text-[11px] transition ${
                            item.id === selected.id
                              ? "border-[#38BDF8] bg-[#38BDF8]/15 text-[#F4F6FA]"
                              : "border-white/10 bg-[#0A0C12] text-[#C5CBD8] hover:border-white/25"
                          }`}
                        >
                          <span className="font-mono text-[#FFEBB9]">#{item.id}</span>{" "}
                          {item.attack_type.replace(" Activity", "").replace(" Anomaly", "")}{" "}
                          <span className="font-mono text-[10px] text-[#9AA2B5]">
                            ({formatShortTime(item.first_seen).replace(" UTC", "")})
                          </span>
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* 1. What Happened & Why It Matters (Plain-Language Root Cause Summary) */}
              <XaiPanel
                xai={selected.xai}
                peakScore={selected.peak_score}
                threshold={selected.threshold}
                incidentAttackType={selected.attack_type}
                incidentModel={selected.model}
                activeModel={activeModel}
                section="summary"
              />

              {/* 2. What To Do Now — Interactive OT Response Playbook */}
              <div className="siem-card-soft p-4">
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                  <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#D8F5E3]">
                    <ShieldCheck className="h-4 w-4 text-[#22C55E]" />
                    Recommended OT Response Playbook ({completedSteps.length}/{playbookSteps.length})
                  </h4>
                  <div className="flex items-center gap-2">
                    {completedSteps.length > 0 && (
                      <button
                        type="button"
                        onClick={appendPlaybookToNote}
                        className="rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/12 px-2 py-0.5 text-[11px] font-medium text-[#E0F2FE] hover:bg-[#38BDF8]/20"
                      >
                        Log checked to note
                      </button>
                    )}
                    <span className="font-mono text-[11px] text-[#FFEBB9]">
                      {selected.mitre_id} · {selected.mitre_tactic}
                    </span>
                  </div>
                </div>
                <ol className="space-y-2 text-xs text-[#D6DBE6]">
                  {playbookSteps.map((step, idx) => {
                    const checked = completedSteps.includes(idx);
                    return (
                      <li key={idx}>
                        <label className="flex cursor-pointer items-start gap-2.5 rounded-lg px-2 py-1 transition hover:bg-white/[0.03]">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => togglePlaybookStep(selected.id, idx)}
                            className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[#22C55E]"
                          />
                          <span className={`leading-relaxed ${checked ? "text-[#8E96AA] line-through" : ""}`}>
                            {step}
                          </span>
                        </label>
                      </li>
                    );
                  })}
                </ol>
              </div>

              {/* 3. Progressive Disclosure — Technical Evidence (Channels, Scores, Ensemble, GDN & CEF) */}
              <details className="siem-card-soft p-4">
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2 text-xs font-semibold uppercase tracking-wider text-[#C5CBD8] hover:text-[#F4F6FA]">
                  <span>Technical Evidence &amp; Telemetry Attribution</span>
                  <span className="font-mono text-[11px] font-normal normal-case text-[#9AA2B5]">
                    Score {selected.peak_score.toFixed(3)}
                    {selected.threshold ? ` / ${selected.threshold.toFixed(3)}` : ""} · Top{" "}
                    {selected.xai.top_features?.length ?? 0} channels · CEF
                  </span>
                </summary>
                <div className="mt-4 space-y-4">
                  {selected.xai.matched_rules && selected.xai.matched_rules.length > 0 && (
                    <div className="rounded-lg border border-white/10 bg-[#0A0C12] p-3">
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#C5CBD8]">
                        Matched Deterministic Rules &amp; Conduit Policies ({selected.xai.matched_rules.length})
                      </div>
                      <div className="space-y-1.5">
                        {selected.xai.matched_rules.map((r, idx) => (
                          <div key={`${r.rule_id}-${idx}`} className="rounded border border-white/8 bg-[#0E111A] px-2.5 py-1.5 text-xs">
                            <span className="font-mono font-semibold text-[#FFEBB9]">{r.rule_id}</span>{" "}
                            <span className="font-medium text-[#F4F6FA]">{r.title}</span>
                            <div className="mt-0.5 font-mono text-[11px] text-[#A3ABBD]">{r.evidence}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  <XaiPanel
                    xai={selected.xai}
                    peakScore={selected.peak_score}
                    threshold={selected.threshold}
                    incidentAttackType={selected.attack_type}
                    incidentModel={selected.model}
                    activeModel={activeModel}
                    section="technical"
                  />
                  <div className="rounded-lg border border-white/8 bg-[#0A0C12] p-3">
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#A3ABBD]">
                      Raw SIEM CEF Export Payload
                    </div>
                    <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-[#FFEBB9]/90">
                      {selected.cef || "No CEF payload"}
                    </pre>
                  </div>
                </div>
              </details>
            </div>
          )}
        </div>
      </div>

      {/* Safe Bulk Resolve Confirmation Modal */}
      {bulkModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
          <div className="siem-card w-full max-w-md space-y-4 p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-[#F96246]" />
                <h3 className="text-base font-semibold text-[#F4F6FA]">
                  Confirm Bulk Resolution ({selectedActionableIds.length})
                </h3>
              </div>
              <button
                onClick={() => setBulkModalOpen(false)}
                className="rounded p-1 text-[#A3ABBD] hover:text-[#F4F6FA]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="text-xs text-[#C5CBD8]">
              You are about to mark <strong className="text-[#FFEBB9]">{selectedActionableIds.length}</strong> selected
              incident{selectedActionableIds.length === 1 ? "" : "s"} as <strong>Resolved</strong>. This action is
              recorded in the immutable audit trail (you can revert it immediately via Undo).
            </p>

            <div className="space-y-2">
              <label className="block text-xs font-medium text-[#E4E8F0]">
                Mandatory Closure Reason <span className="text-[#F9103A]">*</span>
              </label>
              <div className="flex flex-wrap gap-1.5">
                {CLOSURE_PRESETS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setBulkReason(preset)}
                    className={`rounded-md border px-2 py-1 text-[11px] transition ${
                      bulkReason === preset
                        ? "border-[#F96246] bg-[#F96246]/20 text-[#FFEBB9]"
                        : "border-white/10 bg-[#0D1017] text-[#A3ABBD] hover:border-white/25 hover:text-[#F4F6FA]"
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
              <textarea
                value={bulkReason}
                onChange={(e) => setBulkReason(e.target.value)}
                rows={2}
                placeholder="Enter justification for closing these incidents..."
                className="w-full rounded-lg border border-white/15 bg-[#0A0C12] p-2.5 text-xs text-[#F4F6FA] placeholder-[#8E96AA] focus:border-[#F96246] focus:outline-none"
              />
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => setBulkModalOpen(false)}
                className="rounded-lg border border-white/12 px-3.5 py-1.5 text-xs font-medium text-[#D6DBE6] hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                disabled={busy || !bulkReason.trim()}
                onClick={confirmBulkResolve}
                className="rounded-lg bg-[#F9103A] px-4 py-1.5 text-xs font-semibold text-white transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Confirm Resolve ({selectedActionableIds.length})
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
