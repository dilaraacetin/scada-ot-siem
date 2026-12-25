import { CheckCheck, GitBranch, List, RotateCcw, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { SiemApiClient } from "../api/client";
import type {
  DeviceRecord,
  IncidentRecord,
  IncidentStatus,
  ModelName,
  SuppressionRule,
} from "../api/types";
import { AttackChainList } from "../components/incidents/AttackChainList";
import { BulkTriageModal } from "../components/incidents/BulkTriageModal";
import { IncidentDetailPanel } from "../components/incidents/IncidentDetailPanel";
import { IndividualIncidentList } from "../components/incidents/IndividualIncidentList";
import { SuppressionsPanel } from "../components/incidents/SuppressionsPanel";
import {
  SEVERITY_FILTERS,
  STATUS_FILTERS,
  type UndoBatch,
  filterAndSortIncidents,
  groupAssetChains,
} from "../components/incidents/incidentUtils";
import { KpiStrip, PageHeader } from "../components/layout/PageHeader";
import { formatStatusLabel, parseUtcIso } from "../utils/format";

interface Props {
  client: SiemApiClient;
  incidents: IncidentRecord[];
  incidentTotal: number;
  statusCounts: Record<string, number>;
  suppressions: SuppressionRule[];
  activeModel: ModelName;
  devices: DeviceRecord[];
  selectedId: number | null;
  activeSubTab: string;
  onSubTabChange: (sub: string) => void;
  onSelect: (id: number | null) => void;
  onRefresh: () => Promise<void>;
}

export function IncidentsPage({
  client,
  incidents,
  incidentTotal,
  statusCounts,
  suppressions,
  activeModel,
  devices,
  selectedId,
  activeSubTab,
  onSubTabChange,
  onSelect,
  onRefresh,
}: Props) {
  const subTab = activeSubTab === "suppressions" ? "suppressions" : "queue";

  const [filter, setFilter] = useState<string>("OPEN");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [sortMode, setSortMode] = useState<"risk" | "newest">("risk");
  const [viewMode, setViewMode] = useState<"individual" | "chains">("chains");
  const [expandedChainKey, setExpandedChainKey] = useState<string | null>(null);
  const [search, setSearch] = useState<string>("");

  const [notes, setNotes] = useState<string>("");
  const [showNoteBox, setShowNoteBox] = useState<boolean>(false);
  const noteInputRef = useRef<HTMLTextAreaElement | null>(null);
  const [suppressOnFp, setSuppressOnFp] = useState<boolean>(false);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [feedback, setFeedback] = useState<string>("");

  const [checkedIds, setCheckedIds] = useState<Set<number>>(new Set());
  const [bulkModalOpen, setBulkModalOpen] = useState<boolean>(false);
  const [bulkReason, setBulkReason] = useState<string>("");
  const [undoBatch, setUndoBatch] = useState<UndoBatch | null>(null);
  const [playbookChecks, setPlaybookChecks] = useState<Record<number, number[]>>({});

  const deviceById = useMemo(() => {
    const map = new Map<number, DeviceRecord>();
    for (const d of devices) map.set(d.id, d);
    return map;
  }, [devices]);

  useEffect(() => {
    if (selectedId === null) return;
    const match = incidents.find((i) => i.id === selectedId);
    if (match && filter !== "ALL" && match.status !== filter) {
      setFilter(match.status);
    }
  }, [selectedId, incidents, filter]);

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

  const filtered = useMemo(
    () =>
      filterAndSortIncidents(incidents, deviceById, {
        statusFilter: filter,
        severityFilter,
        search,
        sortMode,
      }),
    [incidents, deviceById, filter, severityFilter, search, sortMode]
  );

  const assetChains = useMemo(
    () => groupAssetChains(filtered, deviceById, sortMode),
    [filtered, deviceById, sortMode]
  );

  const selected = filtered.find((i) => i.id === selectedId) ?? filtered[0] ?? null;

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

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || bulkModalOpen || subTab !== "queue") return;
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
  }, [filtered, selected?.id, onSelect, bulkModalOpen, subTab]);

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
    setCheckedIds((prev) => {
      const next = new Set(prev);
      for (const id of visibleActionableIds) {
        if (allVisibleSelected) next.delete(id);
        else next.add(id);
      }
      return next;
    });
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

  async function handleRevokeSuppression(ruleId: number) {
    setBusy(true);
    try {
      await client.deleteSuppression(ruleId);
      await onRefresh();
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

  function togglePlaybookStep(incId: number, idx: number) {
    setPlaybookChecks((prev) => {
      const cur = prev[incId] ?? [];
      const next = cur.includes(idx) ? cur.filter((x) => x !== idx) : [...cur, idx].sort((a, b) => a - b);
      return { ...prev, [incId]: next };
    });
  }

  function appendPlaybookToNote(steps: string[]) {
    if (!selected) return;
    const checked = playbookChecks[selected.id] ?? [];
    if (checked.length === 0) return;
    const summary = checked.map((i) => `[x] ${steps[i]}`).join("\n");
    setNotes((prev) => (prev.trim() ? `${prev.trim()}\n${summary}` : summary));
    setShowNoteBox(true);
    setFeedback(`Added ${checked.length} completed playbook step(s) to draft note.`);
  }

  const selectedDevice = selected?.affected_device_id ? deviceById.get(selected.affected_device_id) : undefined;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incidents"
        subtitle="Correlated OT/ICS incidents, explainable AI attribution, interactive MITRE playbooks, and FP suppression"
        subTabs={[
          { id: "queue", label: "Triage Queue", count: counts.OPEN + counts.INVESTIGATING },
          { id: "suppressions", label: "Suppressions & Mutes", count: suppressions.length },
        ]}
        activeSubTab={subTab}
        onSubTabChange={onSubTabChange}
      />

      <KpiStrip
        items={[
          {
            label: "Open",
            value: counts.OPEN,
            accent: counts.OPEN > 0 ? "crimson" : "default",
            caption: "Untriaged alerts awaiting analyst review",
          },
          {
            label: "Investigating",
            value: counts.INVESTIGATING,
            accent: counts.INVESTIGATING > 0 ? "ice" : "default",
            caption: "Active SOC response in progress",
          },
          {
            label: "Resolved",
            value: counts.RESOLVED,
            accent: "green",
            caption: "Closed with immutable audit trail",
          },
          {
            label: "False Positives",
            value: counts.FALSE_POSITIVE,
            accent: "cream",
            caption: `${suppressions.length} active suppression/mute rules`,
          },
        ]}
      />

      {subTab === "suppressions" ? (
        <SuppressionsPanel suppressions={suppressions} busy={busy} onRevoke={handleRevokeSuppression} />
      ) : (
        <div className="space-y-4">
          {undoBatch && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E4E4E7]/35 bg-[#E4E4E7]/10 px-4 py-2.5 text-xs text-[#E4E4E7]">
              <span>{undoBatch.label}</span>
              <div className="flex items-center gap-2">
                <button
                  disabled={busy}
                  onClick={handleUndo}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#E4E4E7]/50 bg-[#E4E4E7]/15 px-3 py-1 font-semibold text-[#E4E4E7] transition hover:bg-[#E4E4E7]/25 disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Undo
                </button>
                <button
                  onClick={() => setUndoBatch(null)}
                  aria-label="Dismiss undo"
                  className="rounded p-1 text-[#E4E4E7]/75 hover:text-[#E4E4E7]"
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
                      ? "border-white/25 bg-white/[0.08] text-[#FAFAFA]"
                      : "border-white/[0.08] bg-[#111114] text-[#939CB0] hover:border-white/20 hover:text-[#FAFAFA]"
                  }`}
                >
                  {formatStatusLabel(st)}{" "}
                  <span className="ml-1 font-mono text-[10px] opacity-80">({counts[st] ?? 0})</span>
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#667085]" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter queue..."
                  className="w-52 rounded-lg border border-white/[0.09] bg-[#111114] py-1.5 pl-8 pr-3 text-xs text-[#FAFAFA] placeholder-[#667085] focus:border-white/30 focus:outline-none"
                />
              </div>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-white/[0.09] bg-[#111114] px-2.5 py-1.5 text-xs text-[#E4E4E7] focus:border-white/30 focus:outline-none"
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
                className="rounded-lg border border-white/[0.09] bg-[#111114] px-2.5 py-1.5 text-xs text-[#E4E4E7] focus:border-white/30 focus:outline-none"
              >
                <option value="risk">Sort: Risk Priority</option>
                <option value="newest">Sort: Newest First</option>
              </select>

              <button
                disabled={busy || selectedActionableIds.length === 0}
                onClick={() => setBulkModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-[#E4E4E7] transition hover:border-white/25 hover:bg-white/[0.08] disabled:cursor-not-allowed disabled:opacity-40"
              >
                <CheckCheck className="h-3.5 w-3.5" />
                Resolve Selected ({selectedActionableIds.length})
              </button>
            </div>
          </div>

          {incidentTotal > incidents.length && (
            <div className="rounded-lg border border-white/[0.07] bg-[#111114] px-3.5 py-2 text-xs text-[#939CB0]">
              Showing latest <span className="font-mono font-semibold text-[#FAFAFA]">{incidents.length}</span> of{" "}
              <span className="font-mono font-semibold text-[#FAFAFA]">{incidentTotal}</span> recorded incidents.
            </div>
          )}

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <div className="siem-card p-4 xl:col-span-5">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold text-[#FAFAFA]">
                    {viewMode === "chains"
                      ? `Asset Cases (${assetChains.length})`
                      : `Incident Queue (${filtered.length})`}
                  </h3>
                  <span className="hidden font-mono text-[10px] text-[#667085] sm:inline" title="Use J/K or Up/Down arrows">
                    ↑/↓
                  </span>
                </div>

                <div className="inline-flex rounded-lg border border-white/[0.08] bg-[#09090B] p-0.5 text-[11px]">
                  <button
                    onClick={() => setViewMode("individual")}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                      viewMode === "individual" ? "bg-white/[0.10] text-[#FAFAFA]" : "text-[#71717A] hover:text-[#FAFAFA]"
                    }`}
                  >
                    <List className="h-3 w-3" />
                    Individual
                  </button>
                  <button
                    onClick={() => setViewMode("chains")}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                      viewMode === "chains" ? "bg-white/[0.10] text-[#FAFAFA]" : "text-[#71717A] hover:text-[#FAFAFA]"
                    }`}
                  >
                    <GitBranch className="h-3 w-3" />
                    Attack Chains
                  </button>
                </div>
              </div>

              {viewMode === "individual" && visibleActionableIds.length > 0 && (
                <div className="mb-2.5 flex items-center justify-between border-b border-white/[0.06] pb-2 text-[11px] text-[#939CB0]">
                  <label className="inline-flex cursor-pointer items-center gap-1.5 hover:text-[#FAFAFA]">
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAllVisible}
                      className="accent-[#FAFAFA]"
                    />
                    Select all actionable ({visibleActionableIds.length})
                  </label>
                  <span className="text-[10px] text-[#667085]">
                    {sortMode === "risk" ? "By Risk Priority" : "By Most Recent"}
                  </span>
                </div>
              )}

              {filtered.length === 0 ? (
                <p className="py-8 text-center text-xs text-[#7D869B]">No incidents match the current filters.</p>
              ) : viewMode === "chains" ? (
                <AttackChainList
                  groups={assetChains}
                  selectedIncidentId={selected?.id ?? null}
                  expandedChainKey={expandedChainKey}
                  onToggleExpand={setExpandedChainKey}
                  onSelectIncident={onSelect}
                />
              ) : (
                <IndividualIncidentList
                  incidents={filtered}
                  deviceById={deviceById}
                  selectedIncidentId={selected?.id ?? null}
                  checkedIds={checkedIds}
                  showStatusTag={filter === "ALL"}
                  onSelectIncident={onSelect}
                  onToggleCheck={toggleRowCheck}
                />
              )}
            </div>

            <div className="siem-card p-5 xl:col-span-7">
              <IncidentDetailPanel
                incident={selected}
                device={selectedDevice}
                activeModel={activeModel}
                relatedAssetIncidents={relatedAssetIncidents}
                notes={notes}
                showNoteBox={showNoteBox}
                noteInputRef={noteInputRef}
                suppressOnFp={suppressOnFp}
                busy={busy}
                copied={copied}
                feedback={feedback}
                completedPlaybookSteps={selected ? (playbookChecks[selected.id] ?? []) : []}
                onSelectIncident={onSelect}
                onTriage={handleTriage}
                onSaveNote={handleSaveNoteOnly}
                onNotesChange={setNotes}
                onToggleNoteBox={() => {
                  setShowNoteBox((v) => !v);
                  setTimeout(() => noteInputRef.current?.focus(), 40);
                }}
                onToggleSuppressOnFp={setSuppressOnFp}
                onCopyCef={handleCopyCef}
                onTogglePlaybookStep={togglePlaybookStep}
                onAppendPlaybookToNote={appendPlaybookToNote}
              />
            </div>
          </div>

          <BulkTriageModal
            open={bulkModalOpen}
            count={selectedActionableIds.length}
            reason={bulkReason}
            busy={busy}
            onReasonChange={setBulkReason}
            onClose={() => setBulkModalOpen(false)}
            onConfirm={confirmBulkResolve}
          />
        </div>
      )}
    </div>
  );
}
