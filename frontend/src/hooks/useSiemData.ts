import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { DEFAULT_API_BASE, SiemApiClient, buildWsUrl } from "../api/client";
import type {
  AnomalyStatus,
  AuditRecord,
  BenchmarkResponse,
  ConduitPolicyRule,
  DeviceRecord,
  IncidentRecord,
  ScorePoint,
  SuppressionRule,
  SyslogRecord,
} from "../api/types";
import type { TabId } from "../utils/urlState";

export function useSiemData(
  apiKey: string,
  tab: TabId,
  streamPaused: boolean,
  onNewIncidentAlert: () => void
) {
  const client = useMemo(() => new SiemApiClient(DEFAULT_API_BASE, apiKey), [apiKey]);
  const streamPausedRef = useRef(streamPaused);
  const onNewIncidentRef = useRef(onNewIncidentAlert);

  useEffect(() => {
    streamPausedRef.current = streamPaused;
  }, [streamPaused]);

  useEffect(() => {
    onNewIncidentRef.current = onNewIncidentAlert;
  }, [onNewIncidentAlert]);

  const [status, setStatus] = useState<AnomalyStatus | null>(null);
  const [scores, setScores] = useState<ScorePoint[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [incidentTotal, setIncidentTotal] = useState<number>(0);
  const [statusCounts, setStatusCounts] = useState<Record<string, number>>({});
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [conduitPolicies, setConduitPolicies] = useState<ConduitPolicyRule[]>([]);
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
      if (tab === "lab") {
        setBenchmarkLoading(true);
        try {
          setBenchmark(await client.getBenchmark());
        } finally {
          setBenchmarkLoading(false);
        }
      } else if (tab === "infrastructure") {
        const [logs, rules, pols] = await Promise.all([
          client.getSyslog(60),
          client.getSuppressions(),
          client.getConduitPolicies(),
        ]);
        setSyslog(logs);
        setSuppressions(rules);
        setConduitPolicies(pols);
      } else if (tab === "incidents") {
        setSuppressions(await client.getSuppressions());
      } else if (tab === "settings") {
        const [logs, rules] = await Promise.all([
          client.getAuditLogs(60),
          client.getSuppressions(),
        ]);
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
            onNewIncidentRef.current();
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

  return {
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
  };
}
