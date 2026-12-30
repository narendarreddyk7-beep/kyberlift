import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api, ApiError, setToken } from "../api";
import App from "../App";
import { FindingsTable } from "../pages/Findings";
import { GraphView } from "../pages/Graph";
import { AIPanel } from "../pages/FindingDetail";
import { MigrationView } from "../pages/Migrations";
import { PullRequestPanel } from "../pages/Verifications";
import type { Verification } from "../types";
import { Diff, Tag } from "../ui";
import { finding, migration, mockApi } from "./fixtures";

const at = (path: string) => render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
const EMPTY_DASH = { repositories: 0, scans: 0, findings_total: 0, findings_by_risk: {}, findings_requiring_review: 0, active_migration_plans: 0, successful_verifications: 0, blocked_migrations: 0, recent_scans: [] };

describe("API client", () => {
  it("turns the API's error body into a readable error", async () => {
    mockApi({ "/repositories": { error: { code: "outside_workspace", message: "The path is outside the approved workspaces." } } }, { "/repositories": 403 });
    await expect(api.registerRepository("x", "/etc")).rejects.toMatchObject({ status: 403, code: "outside_workspace", message: "The path is outside the approved workspaces." });
  });
  it("explains an unreachable API instead of failing silently", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("network")));
    await expect(api.dashboard()).rejects.toBeInstanceOf(ApiError);
    await expect(api.dashboard()).rejects.toThrow(/make api/);
  });
  it("sends the bearer token only when one is set", async () => {
    const calls = mockApi({ "/repositories": [] });
    await api.repositories();
    setToken("t0ken");
    await api.repositories();
    expect((calls[0].init?.headers as Record<string, string>).Authorization).toBeUndefined();
    expect((calls[1].init?.headers as Record<string, string>).Authorization).toBe("Bearer t0ken");
  });
});

describe("dashboard", () => {
  it("shows an empty state, not zeros dressed up as results", async () => {
    mockApi({ "/dashboard": EMPTY_DASH });
    at("/dashboard");
    expect(await screen.findByText("No repository is registered yet.")).toBeInTheDocument();
    expect(screen.queryByText("Findings in latest scans")).not.toBeInTheDocument();
  });
  it("shows the numbers the API returned", async () => {
    mockApi({ "/dashboard": { ...EMPTY_DASH, repositories: 2, scans: 3, findings_total: 5, findings_by_risk: { HIGH: 2, MEDIUM: 2, UNKNOWN: 1 }, findings_requiring_review: 5 } });
    at("/dashboard");
    const figure = (await screen.findByText("Findings requiring review")).closest("a")!;
    expect(within(figure).getByText("5")).toBeInTheDocument();
    expect(screen.getByText("Unknown")).toBeInTheDocument();
  });
  it("shows the API's message and a retry when loading fails", async () => {
    mockApi({ "/dashboard": { error: { code: "unauthorized", message: "A valid bearer token is required." } } }, { "/dashboard": 401 });
    at("/dashboard");
    expect(await screen.findByRole("alert")).toHaveTextContent("A valid bearer token is required.");
    expect(screen.getByText("Sign in again, or enter the API token under Settings.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });
});

describe("findings table", () => {
  const items = [
    finding({ finding_id: "KLF-a", risk_level: "MEDIUM", algorithm: "RSA-PKCS1v15", cryptographic_purpose: "DIGITAL_SIGNATURE", file_path: "sign.go" }),
    finding({ finding_id: "KLF-b", risk_level: "HIGH" }),
    finding({ finding_id: "KLF-c", risk_level: "UNKNOWN", algorithm: "RSA", cryptographic_purpose: "KEY_GENERATION", file_path: "keys.go" }),
  ];
  const ids = () => screen.getAllByRole("link").map((a) => a.textContent);
  const show = () => render(<MemoryRouter><FindingsTable items={items} /></MemoryRouter>);

  it("sorts by severity by default and re-sorts on request", async () => {
    show();
    expect(ids()).toEqual(["KLF-b", "KLF-a", "KLF-c"]);
    await userEvent.click(screen.getByRole("button", { name: /Algorithm/ }));
    expect(ids()).toEqual(["KLF-c", "KLF-a", "KLF-b"]);
    expect(screen.getByRole("columnheader", { name: /Algorithm/ })).toHaveAttribute("aria-sort", "ascending");
  });
  it("filters by risk and by search text and says how many are shown", async () => {
    show();
    await userEvent.selectOptions(screen.getByLabelText("Risk"), "HIGH");
    expect(ids()).toEqual(["KLF-b"]);
    expect(screen.getByText("Showing 1 of 3 findings")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Risk"), "");
    await userEvent.type(screen.getByRole("searchbox"), "keys.go");
    expect(ids()).toEqual(["KLF-c"]);
    await userEvent.type(screen.getByRole("searchbox"), "zzz");
    expect(screen.getByText("No finding matches these filters.")).toBeInTheDocument();
  });
  it("hides library imports with no use found until asked", async () => {
    const base = finding({}).source_evidence;
    const withImports = [
      ...items,
      finding({ finding_id: "KLF-i1", risk_level: "INFORMATIONAL", source_evidence: { ...base, rule_id: "java-import-only" } }),
      finding({ finding_id: "KLF-i2", risk_level: "INFORMATIONAL", source_evidence: { ...base, rule_id: "py-import-only" } }),
      finding({ finding_id: "KLF-pq", risk_level: "INFORMATIONAL", source_evidence: { ...base, rule_id: "go-circl-mlkem" } }),
    ];
    render(<MemoryRouter><FindingsTable items={withImports} /></MemoryRouter>);
    expect(ids()).not.toContain("KLF-i1");
    expect(ids()).toContain("KLF-pq"); // informational, but not just an import
    expect(screen.getByText("Showing 4 of 6 findings")).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("Show 2 library imports with no use found"));
    expect(ids()).toEqual(expect.arrayContaining(["KLF-i1", "KLF-i2"]));
    expect(screen.getByText("Showing 6 of 6 findings")).toBeInTheDocument();
  });
});

describe("migration preview", () => {
  it("asks for confirmation before approving and verifying", async () => {
    const onVerify = vi.fn();
    render(<MemoryRouter><MigrationView m={migration()} onVerify={onVerify} busy={false} /></MemoryRouter>);
    expect(screen.getByLabelText("Proposed diff")).toHaveTextContent("tls.X25519MLKEM768");
    await userEvent.click(screen.getByRole("button", { name: "Approve plan and verify" }));
    expect(onVerify).not.toHaveBeenCalled();
    expect(screen.getByText(/Your repository is not modified/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onVerify).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Approve plan and verify" }));
    await userEvent.click(screen.getByRole("button", { name: "Approve and verify" }));
    expect(onVerify).toHaveBeenCalledTimes(1);
  });
  it("offers no verify button when nothing was proposed, and says why", () => {
    const m = migration({ status: "NO_CHANGES", diff: "", applied: [], skipped: [{ finding_id: "KLF-1", file_path: "c.go", start_line: 5, state: "BLOCKED", reasons: ["go.mod declares go 1.22"] }] });
    render(<MemoryRouter><MigrationView m={m} onVerify={vi.fn()} busy={false} /></MemoryRouter>);
    expect(screen.queryByRole("button", { name: /verify/i })).not.toBeInTheDocument();
    expect(screen.getByText("No change is proposed.")).toBeInTheDocument();
    expect(screen.getByText("go.mod declares go 1.22")).toBeInTheDocument();
  });
  it("links to the result instead of verifying twice", () => {
    render(<MemoryRouter><MigrationView m={migration({}, ["ver-9"])} onVerify={vi.fn()} busy={false} /></MemoryRouter>);
    expect(screen.queryByRole("button", { name: /Approve/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "See verification result" })).toHaveAttribute("href", "/verifications/ver-9");
  });
});

describe("repositories", () => {
  it("validates the path before sending and shows the server's refusal", async () => {
    const calls = mockApi({
      "/repositories": (init?: RequestInit) => (init?.method === "POST" ? { error: { code: "outside_workspace", message: "The path is outside the approved workspaces." } } : []),
      "/settings": { approved_workspaces: ["/work"], scanner: { languages: [], ignored_directories: [] }, github_integration: {}, ai_assistant: {} },
    }, {});
    at("/repositories");
    await screen.findByText("No repository is registered yet.");
    const submit = screen.getByRole("button", { name: "Register repository" });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Name"), "demo");
    await userEvent.type(screen.getByLabelText("Directory path"), "relative/dir");
    expect(screen.getByText("Enter an absolute path.")).toBeInTheDocument();
    expect(submit).toBeDisabled();
    expect(calls.some((c) => c.init?.method === "POST")).toBe(false);
  });
});

describe("components", () => {
  it("labels severity with a word, not colour alone", () => {
    render(<><Tag value="CRITICAL" /><Tag value="NEEDS_CONTEXT" /></>);
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("Needs context")).toBeInTheDocument();
  });
  it("renders repository content as text, never as markup", () => {
    const { container } = render(<Diff text={'+<img src=x onerror="alert(1)">\n-<script>alert(1)</script>'} />);
    expect(container.querySelector("img, script")).toBeNull();
    expect(container).toHaveTextContent('<img src=x onerror="alert(1)">');
  });
  it("draws inferred relationships differently from confirmed ones", () => {
    const { container } = render(<GraphView graph={{
      nodes: [{ id: "op:1", type: "operation", label: "ecdh.P256", attributes: {} }, { id: "alg:a", type: "algorithm", label: "ECDH (P-256)", attributes: {} }, { id: "alg:b", type: "algorithm", label: "ECDH", attributes: {} }],
      edges: [{ source: "op:1", target: "alg:a", type: "USES", certainty: "CONFIRMED", evidence: "rule" }, { source: "op:1", target: "alg:b", type: "USES", certainty: "INFERRED", evidence: "heuristic" }],
      notes: ["No peers."],
    }} />);
    const paths = [...container.querySelectorAll("path")];
    expect(paths).toHaveLength(2);
    expect(paths.filter((p) => p.getAttribute("stroke-dasharray")).length).toBe(1);
    expect(screen.getByText(/Inferred by a heuristic/)).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(3);
  });
});

describe("navigation", () => {
  it("has a landing page without invented customers or certification claims", async () => {
    mockApi({});
    at("/");
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(/quantum computer could break/);
    const text = document.body.textContent ?? "";
    expect(text).toMatch(/not certified or validated/);
    expect(text).not.toMatch(/trusted by|testimonial|customers|% faster|quantum-proof/i);
  });
  it("explains an unknown address", async () => {
    mockApi({});
    at("/nope");
    await waitFor(() => expect(screen.getByText("There is nothing at this address.")).toBeInTheDocument());
  });
});

describe("pull request panel", () => {
  const ver = (over: Partial<Verification> = {}): Verification => ({
    id: "ver-1", migration_id: "mig-1", status: "PASSED", state: "VERIFIED", executed_at: "2026-11-12T00:00:00Z", evidence: [], pull_request: null,
    verification: {} as Verification["verification"], ...over,
  });

  it("explains how to connect GitHub when it is not configured", async () => {
    mockApi({ "/github/status": { configured: false } });
    render(<MemoryRouter><PullRequestPanel v={ver()} onOpened={vi.fn()} /></MemoryRouter>);
    expect(await screen.findByText(/GitHub is not connected/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open pull request" })).not.toBeInTheDocument();
  });
  it("asks before opening and sends the approval only after confirmation", async () => {
    const calls = mockApi({
      "/github/status": { configured: true },
      "/github/repositories": ["octo/demo"],
      "/migrations/mig-1/pull-request": { id: "pr-1", github_repository: "octo/demo", number: 3, url: "https://github.com/octo/demo/pull/3", branch: "kyberlift/x", base_branch: "main", head_sha: "a", state: "OPEN", created_at: "", updated_at: "" },
    });
    const onOpened = vi.fn();
    render(<MemoryRouter><PullRequestPanel v={ver()} onOpened={onOpened} /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: "Choose a GitHub repository" }));
    await userEvent.click(await screen.findByRole("button", { name: "Open pull request" }));
    expect(screen.getByText(/Nothing is merged/)).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes("pull-request"))).toBe(false);
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Open pull request" }));
    await waitFor(() => expect(onOpened).toHaveBeenCalled());
    const sent = calls.find((c) => c.url.includes("pull-request"))!;
    expect(JSON.parse(String(sent.init?.body))).toEqual({ verification_id: "ver-1", github_repository: "octo/demo", approve: true, draft: false });
  });
  it("offers nothing for a verification that did not pass, without calling GitHub", () => {
    const calls = mockApi({ "/github/status": { configured: true } });
    render(<MemoryRouter><PullRequestPanel v={ver({ status: "FAILED" })} onOpened={vi.fn()} /></MemoryRouter>);
    expect(screen.getByText("Only a passed verification can become a pull request.")).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });
  it("links to an existing pull request instead of offering another", () => {
    const calls = mockApi({ "/github/status": { configured: true } });
    const pr = { id: "p", github_repository: "octo/demo", number: 7, url: "https://github.com/octo/demo/pull/7", branch: "kyberlift/x", base_branch: "main", head_sha: "a", state: "MERGED", created_at: "", updated_at: "" };
    render(<MemoryRouter><PullRequestPanel v={ver({ pull_request: pr })} onOpened={vi.fn()} /></MemoryRouter>);
    expect(screen.getByRole("link", { name: "octo/demo #7" })).toHaveAttribute("href", pr.url);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });
});

describe("AI explanation panel", () => {
  it("says AI is off and sends nothing when it is not configured", async () => {
    const calls = mockApi({ "/ai/status": { provider: "none", configured: false, model: null, external: false, allow_code_to_external: false, problems: [] } });
    render(<AIPanel scanId="s" findingId="f" />);
    expect(await screen.findByText(/AI is off, so nothing from this repository is sent anywhere/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(calls.every((c) => !c.url.includes("/ai/explain"))).toBe(true);
  });
  it("sends code only when ticked, shows text as text, and shows warnings", async () => {
    const calls = mockApi({
      "/ai/status": { provider: "anthropic", configured: true, model: "m", external: true, allow_code_to_external: false, problems: [] },
      "/ai/explain": { deterministic: {}, ai_used: true, ai_text: "<b>not markup</b> Swap ECDH for SLH-DSA.", provider: "anthropic", model: "m", external: true, code_sent: false, input_sha256: "x", warnings: ["The AI text suggests a signature scheme for key establishment."], note: "Advisory only." },
    });
    const { container } = render(<AIPanel scanId="s" findingId="f" />);
    expect(await screen.findByText(/Code is never sent to it/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Ask AI to explain this finding" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("signature scheme for key establishment");
    expect(container.querySelector("b")).toBeNull();
    expect(JSON.parse(String(calls.find((c) => c.url.includes("/ai/explain"))!.init?.body)).include_code).toBe(false);
    await userEvent.click(screen.getByLabelText("Include the code excerpt"));
    await userEvent.click(screen.getByRole("button", { name: "Ask AI to explain this finding" }));
    await waitFor(() => expect(calls.filter((c) => c.url.includes("/ai/explain"))).toHaveLength(2));
    expect(JSON.parse(String(calls.filter((c) => c.url.includes("/ai/explain"))[1].init?.body)).include_code).toBe(true);
  });
});

describe("accounts", () => {
  const signedIn = (role: string, repositories: Record<string, string> = {}) =>
    ({ authenticated: true, mode: "accounts", name: "vera", role, repositories });
  const REPO = { id: "r1", name: "demo", path: "/w/demo", created_at: "2026-01-01T00:00:00Z", scan_count: 0, last_scan_id: null };

  it("marks every request so the server can refuse cross-site writes", async () => {
    const calls = mockApi({ "/repositories": [] });
    await api.repositories();
    expect((calls[0].init?.headers as Record<string, string>)["X-Kyberlift-Request"]).toBe("1");
    expect(calls[0].init?.credentials).toBe("same-origin");
  });

  it("asks for a sign-in when the server uses accounts, then shows the app", async () => {
    let me: unknown = { authenticated: false, mode: "accounts" };
    const calls = mockApi({
      "/auth/me": () => me,
      "/auth/login": () => { me = signedIn("admin"); return { authenticated: true }; },
      "/dashboard": EMPTY_DASH,
    });
    at("/dashboard");
    expect(await screen.findByRole("heading", { name: "Sign in to Kyberlift" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Username"), "vera");
    await userEvent.type(screen.getByLabelText("Password"), "correct horse battery");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("No repository is registered yet.")).toBeInTheDocument();
    const login = calls.find((c) => c.url.endsWith("/auth/login"))!;
    expect(JSON.parse(login.init!.body as string)).toEqual({ username: "vera", password: "correct horse battery" });
    expect(screen.getByText(/Signed in as/)).toHaveTextContent("Signed in as vera (admin)");
  });

  it("shows the server's reason when the sign-in is refused", async () => {
    mockApi({
      "/auth/me": { authenticated: false, mode: "accounts" },
      "/auth/login": { error: { code: "invalid_credentials", message: "The username or password is wrong, or the account is disabled." } },
    }, { "/auth/login": 401 });
    at("/dashboard");
    await userEvent.type(await screen.findByLabelText("Username"), "vera");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The username or password is wrong");
    expect(screen.queryByText(/enter the API token/)).not.toBeInTheDocument();
  });

  it("hides controls a viewer cannot use", async () => {
    mockApi({ "/auth/me": signedIn("viewer", { r1: "viewer" }), "/repositories": [REPO], "/repositories/r1": REPO, "/scans": [] });
    at("/repositories");
    expect(await screen.findByText(/Only an admin can register new ones/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register repository" })).not.toBeInTheDocument();
    cleanup();
    at("/repositories/r1");
    expect(await screen.findByRole("heading", { name: "demo" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start a scan" })).not.toBeInTheDocument();
    expect(screen.getByText(/needs the operator role on this repository/)).toBeInTheDocument();
  });

  it("offers a scan to an operator of that repository", async () => {
    mockApi({ "/auth/me": signedIn("operator", { r1: "operator" }), "/repositories/r1": REPO, "/scans": [] });
    at("/repositories/r1");
    expect(await screen.findByRole("button", { name: "Start a scan" })).toBeInTheDocument();
  });

  it("signs out", async () => {
    let me: unknown = signedIn("operator");
    const calls = mockApi({ "/auth/me": () => me, "/auth/logout": () => { me = { authenticated: false, mode: "accounts" }; return {}; }, "/dashboard": EMPTY_DASH });
    at("/dashboard");
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Kyberlift" })).toBeInTheDocument();
    expect(calls.some((c) => c.url.endsWith("/auth/logout") && c.init?.method === "POST")).toBe(true);
  });
});

describe("background jobs", () => {
  const REPO = { id: "r1", name: "demo", path: "/w/demo", created_at: "2026-01-01T00:00:00Z", scan_count: 0, last_scan_id: null };
  const job = (over: Record<string, unknown>) => ({
    id: "job-1", kind: "scan", status: "QUEUED", repository_id: "r1", worker: null, step: null,
    done: null, total: null, result_kind: null, result_id: null, error_code: null, error: null,
    created_at: "2026-01-01T00:00:00Z", started_at: null, finished_at: null, ...over,
  });

  it("follows a queued scan to the end and then reloads", async () => {
    const states = [
      job({ status: "QUEUED" }),
      job({ status: "RUNNING", step: "reading source files" }),
      job({ status: "RUNNING", step: "storing findings", done: 1, total: 2 }),
      job({ status: "SUCCEEDED", result_kind: "scan", result_id: "scan-9" }),
    ];
    let polls = 0;
    const calls = mockApi({
      "/auth/me": { authenticated: true, mode: "local", name: "local", role: "admin", repositories: {} },
      "/repositories/r1": REPO,
      "/scans": (init?: RequestInit) => (init?.method === "POST" ? states[0] : []),
      "/jobs/job-1": () => states[Math.min(++polls, states.length - 1)],
    });
    at("/repositories/r1");
    await userEvent.click(await screen.findByRole("button", { name: "Start a scan" }));
    // The button reports the worker's own words, including the real count.
    expect(await screen.findByRole("button", { name: /Reading source files/ })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /Storing findings \(1 of 2\)/ })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Start a scan" })).toBeEnabled(), { timeout: 5000 });
    expect(calls.filter((c) => c.url.includes("/jobs/job-1")).length).toBeGreaterThan(1);
    // It reloaded the scan list once the job finished.
    expect(calls.filter((c) => c.url.includes("/scans?repository_id=r1")).length).toBeGreaterThan(1);
  }, 20000);

  it("shows the reason a job failed, not a generic error", async () => {
    mockApi({
      "/auth/me": { authenticated: true, mode: "local", name: "local", role: "admin", repositories: {} },
      "/repositories/r1": REPO,
      "/scans": (init?: RequestInit) => (init?.method === "POST" ? job({ status: "QUEUED" }) : []),
      "/jobs/job-1": job({ status: "FAILED", error_code: "invalid_path", error: "The path does not exist." }),
    });
    at("/repositories/r1");
    await userEvent.click(await screen.findByRole("button", { name: "Start a scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The path does not exist.");
  }, 20000);
});

describe("labels", () => {
  it("keeps acronyms in upper case", async () => {
    const { pretty } = await import("../ui");
    expect(pretty("TLS_CONFIGURATION")).toBe("TLS configuration");
    expect(pretty("KEY_ESTABLISHMENT")).toBe("Key establishment");
    expect(pretty("HIGH")).toBe("High");
    expect(pretty("go")).toBe("Go");
  });
});
