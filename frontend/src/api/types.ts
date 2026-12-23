export type ModelName = "gdn" | "tranad" | "lstmae" | "anomtrans" | "ensemble";
export type IncidentStatus = "OPEN" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface XaiFeature {
  channel: string;
  device_id: number | null;
  device_name: string;
  zone: string;
  feature: string;
  observed: number;
  expected: number;
  delta: number;
  error_score: number;
  contribution_pct: number;
}

export interface GdnNeighbor {
  channel: string;
  device_name: string;
  feature: string;
  similarity: number;
}

export interface MatchedRule {
  rule_id: string;
  category: "signature" | "conduit";
  title: string;
  attack_type: string;
  protocol: string;
  severity: Severity;
  device_id: number | null;
  device_name: string;
  zone: string;
  evidence: string;
}

export interface OtAdvisory {
  cve_id: string;
  advisory_id: string;
  vendor: string;
  cvss: number;
  severity: Severity;
  title: string;
  summary: string;
  fixed_in: string;
}

export interface ConduitPolicyRule {
  policy_id: string;
  source_zone: string;
  target_zone: string;
  action: "ALLOW" | "DENY";
  protocols: string;
  rationale: string;
}

export interface XaiPayload {
  method?: string;
  model?: string;
  risk_level?: Severity;
  primary_device_id?: number | null;
  primary_device_name?: string;
  primary_zone?: string;
  top_features?: XaiFeature[];
  model_context?: {
    gdn_correlated_neighbors?: GdnNeighbor[];
    ensemble_votes?: Record<string, boolean>;
    ensemble_ratios?: Record<string, number>;
    ensemble_vote_count?: number;
    ensemble_members?: string[];
    association_discrepancy?: number;
    attention_weight_last?: number;
  };
  suppressed_by_rule?: SuppressionRule;
  mitre?: {
    id: string;
    name: string;
    tactic: string;
    description: string;
    recommended_actions?: string[];
  };
  hysteresis_reason?: string;
  detection_source?: "ML" | "RULE" | "CONDUIT" | "HYBRID";
  matched_rules?: MatchedRule[];
  summary?: string;
}

export interface AnomalyStatus {
  active_model: ModelName;
  requested_model: ModelName;
  available_models: ModelName[];
  threshold: number | null;
  calibration_mode: boolean;
  project_mode: "remote" | "lab";
  total_scores: number;
  last_score_at: string | null;
  auto_calibration_target: number;
  open_incidents: number;
  webhook_url: string;
  attack_scenarios: string[];
}

export interface ScorePoint {
  id: number;
  data_timestamp: string;
  model: string;
  score: number;
  threshold: number | null;
  is_model_anomaly: boolean;
  alert_triggered: boolean;
  ground_truth: boolean;
  calibration_mode: boolean;
  risk_level: Severity;
  attack_type: string;
  mitre_id: string;
  incident_id: number | null;
  is_simulated?: boolean;
  xai: XaiPayload;
}

export interface IncidentRecord {
  id: number;
  status: IncidentStatus;
  severity: Severity;
  model: string;
  attack_type: string;
  protocol: string;
  affected_device_id: number | null;
  affected_device_name: string;
  affected_zone: string;
  mitre_id: string;
  mitre_name: string;
  mitre_tactic: string;
  peak_score: number;
  threshold: number | null;
  hit_count: number;
  first_seen: string;
  last_seen: string;
  updated_at: string;
  analyst_notes: string;
  is_simulated: boolean;
  detection_source?: "ML" | "RULE" | "CONDUIT" | "HYBRID";
  xai: XaiPayload;
  cef: string;
}

export interface DeviceRecord {
  id: number;
  name: string;
  ip_address: string;
  device_type: string;
  station_name: string;
  zone: string;
  conduit: string;
  security_level: string;
  criticality: string;
  vendor?: string;
  firmware_version?: string;
  advisories?: OtAdvisory[];
  critical_cve_count?: number;
  is_reachable: boolean;
  last_latency_ms: number | null;
}

export interface SyslogRecord {
  id: number;
  device_id: number | null;
  timestamp: string;
  source_ip: string;
  facility: string;
  severity: string;
  message: string;
}

export interface AuditRecord {
  id: number;
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  detail: string;
}

export interface SuppressionRule {
  id: number;
  rule_type: "fp_signature" | "maintenance_zone" | "maintenance_device";
  device_id: number | null;
  zone: string | null;
  feature: string | null;
  attack_type: string | null;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  remaining_minutes: number;
}

export interface BenchmarkMetric {
  kind: "deep" | "baseline";
  display_name?: string;
  vus_pr?: number | null;
  vus_pr_ci95?: number | null;
  pr_auc: number | null;
  pr_auc_ci95?: number | null;
  roc_auc: number | null;
  roc_auc_ci95?: number | null;
  f1: number | null;
  f1_ci95?: number | null;
  precision: number | null;
  recall: number | null;
  event_recall?: number | null;
  pa_f1: number | null;
  false_alarm_rate_per_hour: number | null;
  mean_delay_steps: number | null;
  ms_per_step: number;
}

export interface BenignFpEntry {
  display_name: string;
  mean_fp_count: number | null;
  fp_count_ci95: number | null;
  mean_fp_per_hour: number | null;
  fp_per_hour_ci95: number | null;
}

export interface BenchmarkResponse {
  offline_benchmark: {
    generated_at: string;
    seed: number;
    n_seeds?: number;
    total_attack_windows_evaluated?: number;
    generator: string;
    severities: string[];
    results: Record<string, Record<string, BenchmarkMetric>>;
    ablation?: Record<string, BenchmarkMetric>;
    benign_fp_test?: Record<string, BenignFpEntry>;
  } | null;
  online_evaluation: {
    model: string;
    metrics: {
      n_steps: number;
      n_positive: number;
      confusion: { tp: number; fp: number; fn: number; tn: number };
      point: { precision: number | null; recall: number | null; f1: number | null };
      pr_auc: number | null;
      roc_auc: number | null;
      false_alarm_rate_per_hour: number | null;
    };
  } | null;
}
