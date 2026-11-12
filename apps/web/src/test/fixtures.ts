// TEST FIXTURES ONLY. Used by unit tests to stand in for API responses; never imported by the app.
import { vi } from "vitest";
import type { Finding, Migration } from "../types";

export function mockApi(routes: Record<string, unknown | ((init?: RequestInit) => unknown)>, status: Record<string, number> = {}) {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const key = Object.keys(routes).find((k) => url.replace("/api/v1", "").split("?")[0] === k);
    if (!key) return new Response(JSON.stringify({ error: { code: "not_found", message: `No route for ${url}` } }), { status: 404 });
    const value = routes[key];
    const body = typeof value === "function" ? (value as (i?: RequestInit) => unknown)(init) : value;
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status: status[key] ?? 200 });
  }));
  return calls;
}

export const finding = (over: Partial<Finding>): Finding => ({
  finding_id: "KLF-0000000000000001", language: "go", file_path: "server.go", start_line: 12, end_line: 15,
  algorithm: "TLS key exchange groups: X25519, P-256", cryptographic_purpose: "TLS_CONFIGURATION", library: "crypto/tls",
  source_evidence: { rule_id: "go-tls-explicit-classical-groups", detection_kind: "CONFIGURATION", symbol: "crypto/tls.Config.CurvePreferences", snippet: "CurvePreferences: ...", assumptions: [], attributes: {}, in_test_file: false },
  quantum_relevance: "QUANTUM_VULNERABLE", risk_level: "HIGH", risk_rationale: "pinned", confidence: "HIGH", explanation: "x",
  recommended_next_step: "y", migration_status: "DISCOVERED", scan_run_id: "scan-1", repository_name: "demo", ...over,
});

export const migration = (over: Partial<Migration["patch"]> = {}, verificationIds: string[] = []): Migration => ({
  id: "mig-1", repository_id: "repo-1", recipe_id: "go-tls-pq-readiness", preview: true, status: "PREPARED", state: "READY_FOR_REVIEW",
  plan_id: "KLP-abc", created_at: "2026-11-11T10:00:00Z", verification_ids: verificationIds,
  plan: { plan_id: "KLP-abc", items: [], expert_review: [], not_requiring_migration: 0, notice: "" },
  patch: {
    status: "PREPARED", diff: "--- a/server.go\n+++ b/server.go\n@@ -1 +1,2 @@\n+\t\t\ttls.X25519MLKEM768,\n \t\t\ttls.X25519,\n", rollback_diff: "", tests_diff: "",
    checks: [{ name: "scope", required: true, status: "PASSED", detail: "Only planned files changed." }], notice: "This patch is a proposal.",
    applied: [{ finding_id: "KLF-1", finding_location: "server.go:12", file_path: "server.go", summary: "inserted tls.X25519MLKEM768", before: "X25519", after: "X25519MLKEM768, X25519", reason: "pinned" }],
    skipped: [], generated_tests: [], tests_not_generated: [], compatibility_warnings: ["Go 1.24 or newer"], verification_requirements: ["go build"],
    limitations: ["Depends on the peer"], rollback_instructions: "Revert the patch.", standards: [], ...over,
  },
});
