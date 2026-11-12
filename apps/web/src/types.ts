// Shapes returned by the Kyberlift API (see docs/api/openapi.json). Only the fields the UI reads.
export type Risk = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL" | "UNKNOWN";

export interface Repository { id: string; name: string; path: string; created_at: string; scan_count: number; last_scan_id: string | null }
export interface Scan {
  id: string; repository_id: string; status: string; started_at: string; completed_at: string | null;
  findings_total: number; stats: Record<string, unknown>; error: string | null; repository_name?: string;
}
export interface Evidence {
  rule_id: string; detection_kind: string; symbol: string; snippet: string; assumptions: string[];
  attributes: Record<string, unknown>; in_test_file: boolean;
}
export interface Finding {
  finding_id: string; language: string; file_path: string; start_line: number; end_line: number; algorithm: string;
  cryptographic_purpose: string; library: string; source_evidence: Evidence; quantum_relevance: string;
  risk_level: Risk; risk_rationale: string; confidence: string; explanation: string; recommended_next_step: string;
  migration_status: string; scan_run_id?: string; repository_name?: string; repository_row_id?: string;
}
export interface Precondition { id: string; description: string; status: string; detail: string }
export interface PlanItem {
  finding_id: string; file_path: string; start_line: number; algorithm: string; risk_level: Risk; recipe_id: string;
  recipe_name: string; state: string; why: string; recommended_change: string; affected_files: string[];
  preconditions: Precondition[]; blocking_reasons: string[]; tests_required: string[];
  dependencies_on_other_systems: string[]; risks_and_limitations: string[]; rollback: string;
}
export interface ExpertItem { finding_id: string; file_path: string; start_line: number; algorithm: string; risk_level: Risk; state: string; reason: string; suggested_direction: string }
export interface Plan { plan_id: string; items: PlanItem[]; expert_review: ExpertItem[]; not_requiring_migration: number; notice: string }
export interface Check { name: string; required: boolean; status: string; detail: string }
export interface Patch {
  status: string; diff: string; rollback_diff: string; checks: Check[]; notice: string; tests_diff: string;
  applied: { finding_id: string; finding_location: string; file_path: string; summary: string; before: string; after: string; reason: string }[];
  skipped: { finding_id: string; file_path: string; start_line: number; state: string; reasons: string[] }[];
  generated_tests: { path: string; targets: { name: string; role: string; cases: { name: string; covers: string }[] }[] }[];
  tests_not_generated: string[]; compatibility_warnings: string[]; verification_requirements: string[];
  limitations: string[]; rollback_instructions: string; standards: string[];
}
export interface Migration {
  id: string; repository_id: string; recipe_id: string; preview: boolean; status: string; state: string; plan_id: string;
  created_at: string; plan: Plan; patch: Patch; verification_ids: string[];
}
export interface Step { name: string; required: boolean; status: string; detail: string; duration_seconds: number | null; output_tail: string; command: string | null }
export interface VerificationDoc {
  summary: string; steps: Step[]; migration_tests: { name: string; outcome: string }[];
  baseline_generated_tests: { name: string; outcome: string }[]; snapshot_differences: Record<string, string[]>;
  environment: { go_version: string | null; goos_goarch: string | null; isolation: string; trusted_fixture: string | null };
  artifacts: { name: string; sha256: string }[]; compatibility_limitations: string[]; patch_sha256: string;
  source_tree_sha256: string; recipe_id: string; recipe_version: string; blocked_reason: string | null;
}
export interface PullRequest {
  id: string; github_repository: string; number: number; url: string; branch: string; base_branch: string;
  head_sha: string; state: string; created_at: string; updated_at: string;
}
export interface Verification {
  id: string; migration_id: string; repository_id?: string; status: string; state: string; executed_at: string; verification: VerificationDoc;
  evidence: { id: string; kind: string; name: string; sha256: string }[]; pull_request: PullRequest | null;
}
export interface GitHubStatus { configured: boolean; app_id_set: boolean; private_key_file_set: boolean; webhook_secret_set: boolean }
export interface Dashboard {
  repositories: number; scans: number; findings_total: number; findings_by_risk: Record<string, number>;
  findings_requiring_review: number; active_migration_plans: number; successful_verifications: number;
  blocked_migrations: number; recent_scans: Scan[];
}
export interface GraphNode { id: string; type: string; label: string; attributes: Record<string, string> }
export interface GraphEdge { source: string; target: string; type: string; certainty: string; evidence: string }
export interface Graph { nodes: GraphNode[]; edges: GraphEdge[]; notes: string[] }
export interface Recipe { recipe_id: string; version: string; name: string; description: string; transformation: { summary: string }; limitations: string[] }
export interface Assessment {
  category: string; risk_level: Risk; what_was_found: string; purpose: string; why_quantum_matters: string;
  context_needed: string; relevant_standards: string[]; migration_approach: string; facts: string[]; assumptions: string[];
  automation: { supported: boolean; recipe_id: string | null; note: string };
}
export interface FindingDetail {
  finding: Finding; assessment: Assessment; plan_items: PlanItem[]; expert_review: ExpertItem[];
  excerpt: { available: boolean; reason: string; start_line: number; lines: string[] }; repository_id: string;
}
export interface Settings {
  version: string; approved_workspaces: string[]; authentication: string; database: string; verification: string;
  scanner: { languages: string[]; max_file_size_bytes: number; max_files: number; ignored_directories: string[] };
  github_integration: { configured: boolean; note: string; webhook_secret_set?: boolean }; ai_assistant: { configured: boolean; note: string };
}
export interface MigrationSummary {
  id: string; repository_name: string; recipe_id: string; status: string; state: string; created_at: string;
  changes: number; latest_verification: { id: string; status: string } | null;
}
export interface VerificationSummary { id: string; migration_id: string; status: string; executed_at: string; summary: string; recipe_id: string }
export interface AIStatus { provider: string; configured: boolean; model: string | null; external: boolean; allow_code_to_external: boolean; problems: string[] }
export interface AIExplanation {
  deterministic: Record<string, unknown>; ai_used: boolean; ai_text: string | null; provider: string | null; model: string | null;
  external: boolean; code_sent: boolean; input_sha256: string | null; warnings: string[]; note: string;
}

export type Role = "viewer" | "operator" | "admin";
export interface Me {
  authenticated: boolean;
  mode: "local" | "token" | "accounts" | "unknown";
  name: string;
  role: Role;
  repositories: Record<string, Role>; // repository id -> granted role (non-admins)
}

export type JobStatus = "QUEUED" | "RUNNING" | "SUCCEEDED" | "FAILED";
export interface Job {
  id: string;
  kind: "scan" | "preview" | "verify";
  status: JobStatus;
  repository_id: string;
  worker: string | null;
  step: string | null;
  done: number | null;
  total: number | null;
  result_kind: string | null;
  result_id: string | null;
  error_code: string | null;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}
