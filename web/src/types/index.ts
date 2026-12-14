export interface ReleaseBranch {
  id: string;
  name: string;
  ocp_version: string;
  cert_manager_version: string;
  support_start: string | null;
  support_end: string | null;
  is_eus: boolean;
  active: boolean;
  cve_count: number;
  total_effort_days: number;
}

export interface JiraTicketInfo {
  jira_key: string;
  summary: string;
  status: string;
  affected_image: string;
}

export interface MatrixCell {
  risk_level: string;
  fix_type: string;
  effort_tshirt: string;
  effort_hours: number;
  symbol_reachable: boolean;
  component: string;
  jira_verdict: string | null;
  affected_image: string | null;
  jira_ticket_count: number;
  jira_tickets: JiraTicketInfo[];
}

export interface MatrixRow {
  cve_id: string;
  severity: string;
  cvss_score: number | null;
  affected_module: string;
  source: string;
  jira_key: string | null;
  linked_prs: string[];
  jira_ticket_count: number;
  branches: Record<string, MatrixCell>;
}

export interface MatrixOut {
  branch_names: string[];
  rows: MatrixRow[];
}

export interface PlanItemOut {
  id: string;
  branch_name: string;
  target_date: string;
  urgency: string;
  estimated_effort_days: number;
  cve_ids: string[];
  status: string;
  notes: string;
}

export interface ReleasePlanOut {
  id: string;
  name: string;
  status: string;
  created_at: string;
  items: PlanItemOut[];
}

export interface EffortBranchSummary {
  branch_name: string;
  cve_count: number;
  total_effort_days: number;
  s_count: number;
  m_count: number;
  l_count: number;
  xl_count: number;
  na_count: number;
}

export interface EffortSummaryOut {
  branches: EffortBranchSummary[];
  total_effort_days: number;
  total_cve_count: number;
}

export interface BranchCVEOut {
  branch_id: string;
  branch_name: string;
  risk_level: string;
  confidence: string;
  dependency_type: string;
  current_version: string;
  symbol_reachable: boolean;
  fix_type: string | null;
  effort_hours: number;
  effort_tshirt: string;
  component: string;
  jira_verdict: string | null;
  affected_image: string | null;
  jira_tickets: JiraTicketInfo[];
}

export interface CVEDetailOut {
  id: string;
  cve_id: string;
  go_vuln_id: string | null;
  ghsa_id: string | null;
  severity_rating: string;
  cvss_score: number | null;
  affected_module: string;
  affected_package: string;
  vulnerable_versions: string;
  fixed_version: string | null;
  description: string;
  analysis_date: string | null;
  evidence_json: string;
  jira_key: string | null;
  source: string;
  linked_prs: string;
  branches: BranchCVEOut[];
}

export interface ScanRunOut {
  id: string;
  branch_id: string | null;
  branch_name?: string | null;
  scan_type: string;
  started_at: string;
  completed_at: string | null;
  status: string;
  cves_found: number;
  error_log: string;
}

export interface ConfigOut {
  repository: Record<string, unknown>;
  jira: Record<string, unknown>;
  branches: Record<string, unknown>[];
  effort_defaults: Record<string, unknown>;
  urgency_rules: Record<string, unknown>;
}

export type ZStreamStageKey =
  | "create_tracker"
  | "rebase_pr"
  | "cve_analysis"
  | "release_yaml"
  | "version_bump_pr"
  | "art_handoff"
  | "art_stage_builds"
  | "qe_validation";

export type ZStreamStageKind = "form" | "script" | "ui" | "manual" | "group";

export interface ZStreamStage {
  id: string;
  stage_key: ZStreamStageKey;
  sub_key: string;
  order: number;
  title: string;
  kind: ZStreamStageKind;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  exit_code: number | null;
  artifacts: Record<string, unknown>;
  notes: string;
  script_available: boolean;
  unlocked: boolean;
  optional: boolean;
}

export interface ZStreamRun {
  id: string;
  version: string;
  branch_name: string;
  previous_version: string;
  channel: string;
  csv_name: string;
  replaces_csv: string;
  upstream_version: string;
  istio_csr_version: string;
  previous_upstream_version: string;
  previous_istio_csr_version: string;
  ocp_versions: string[];
  target_date: string | null;
  jira_key: string;
  status: string;
  cve_recheck_pending: boolean;
  selected_cve_ids: string[];
  cve_jql: string;
  chaibot_prompt: string;
  cve_buckets: Record<string, string[]>;
  notes: string;
  created_at: string;
  updated_at: string;
  stages: ZStreamStage[];
}

export interface ZStreamRunSummary {
  version: string;
  branch_name: string;
  status: string;
  jira_key: string;
  created_at: string;
}

/** A CM version discovered from the downstream operator repo's branches. */
export interface ZStreamAvailableVersion {
  version: string;
  branch: string;
  cert_manager_version: string;
  istio_csr_version: string;
}

export interface ZStreamAvailableVersions {
  versions: ZStreamAvailableVersion[];
  source: string;
  error: string;
}

export interface ZStreamScriptInfo {
  key: string;
  title: string;
  path: string;
  available: boolean;
}

export interface ZStreamDefaults {
  branch_name?: string;
  previous_version?: string;
  channel?: string;
  csv_name?: string;
  replaces_csv?: string;
  ocp_versions: string[];
  jira_project_key: string;
  jira_issue_type: string;
}

export interface ZStreamPrefill {
  version: string;
  branch_name: string;
  channel: string;
  csv_name: string;
  replaces_csv: string;
  previous_version: string;
  upstream_version: string;
  istio_csr_version: string;
  ocp_versions: string[];
  go_version: string;
  shipped_version: string;
  obd_missing: boolean;
  sources: Record<string, string>;
  warnings: string[];
}

export interface CreateZStreamRunRequest {
  version: string;
  branch_name?: string;
  previous_version?: string;
  channel?: string;
  csv_name?: string;
  replaces_csv?: string;
  upstream_version?: string;
  istio_csr_version?: string;
  ocp_versions?: string[];
  target_date?: string | null;
  notes?: string;
  create_jira_ticket?: boolean;
  existing_jira_key?: string;
}

export interface JqlCveHit {
  cve_id: string;
  jira_key: string;
  summary: string;
  status: string;
  severity: string;
  cvss_score: number | null;
  due_date: string;
  affected_image: string;
}

export interface JqlSearchOut {
  jql: string;
  count: number;
  results: JqlCveHit[];
}

export interface ZStreamStageLog {
  stage_key: string;
  sub_key: string;
  status: string;
  exit_code: number | null;
  log: string;
}

export interface ReleaseYamlOut {
  version: string;
  content: string;
  status: string;
  path: string;
  exists_on_disk: boolean;
}

// ─── QE Validation form ──────────────────────────────────────────
export interface QeComponentImage {
  name: string;
  from_image: string;
  to_image: string;
}

export interface QeIndexImage {
  ocp: string;
  image: string;
  /** Test-cluster platform / kubeconfig, pasted into release-state.yaml
   * (qe.clusters) — shown read-only; consumed by upgrade/e2e steps. */
  platform: string;
  kubeconfig: string;
}

export interface QeInputs {
  version: string;
  previous_version: string;
  channel: string;
  catalog_versions: string[];
  components: QeComponentImage[];
  bundle_digest: string;
  staged_index_pullspec: string;
  index_images: QeIndexImage[];
  state_exists: boolean;
}

export interface QeResultOut {
  component: string;
  log: string;
  fixed_cves: string[];
  exists: boolean;
}

export interface ResolveCatalogOut {
  previous_version: string;
  components: { name: string; from_image: string }[];
  source_catalog: string;
  warnings: string[];
}

/** "Get stage images" — to/from compare pairs read from the ART FBC index. */
export interface ResolveStageImagesOut {
  previous_version: string;
  bundle_digest: string;
  components: { name: string; from_image: string; to_image: string }[];
  source_index: string;
  warnings: string[];
}

export interface RebaseInputs {
  upstream_version?: string;
  istio_csr_version?: string;
  previous_version?: string;
  previous_upstream_version?: string;
  previous_istio_csr_version?: string;
}

/** One component inspected by the rebase check. */
export interface RebaseComponent {
  name: string;
  upstream_repo: string;
  downstream_repo: string;
  /** X.Y line the z-stream is constrained to, e.g. "1.18" */
  line?: string;
  current: string;
  /** Newest upstream release on `line` (the only valid z-stream target) */
  latest: string;
  /** Newest upstream release overall, any minor (information only) */
  latest_any?: string;
  /** Set when a newer minor exists — a y-stream, never used as a target */
  newer_minor?: string;
  /** "rebase available" | "up to date" | "unknown" */
  state?: string;
  rebase_available: boolean;
}

export interface RebaseCheckArtifacts {
  components?: RebaseComponent[];
  rebase_available?: boolean;
}

/** Artifact emitted by sync-operand-deps.sh. */
export interface SyncDepsArtifacts {
  status?: "up_to_date" | "dry_run" | "committed" | "pushed" | string;
  module?: string;
  to?: string;
  branch?: string;
  pr_url?: string;
}

export interface ZStreamToolCheck {
  name: string;
  purpose: string;
  available: boolean;
}

export interface ZStreamPreflight {
  automation_root: string;
  automation_root_exists: boolean;
  safe_mode: boolean;
  /** Components that get a "Raise rebase PR" button on the rebase check. */
  rebase_pr_components?: string[];
  tools: ZStreamToolCheck[];
  missing_required: string[];
}

export interface JiraStatus {
  enabled: boolean;
  credentials_configured?: boolean;
  project_key: string;
  last_sync: string | null;
  jira_linked_cves: number;
  tickets_linked: number;
  cves_with_pr_links: number;
  last_sync_results: Record<string, unknown>;
}
