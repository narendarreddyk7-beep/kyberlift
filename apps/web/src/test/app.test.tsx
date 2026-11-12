import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api, ApiError, setToken } from "../api";
import App from "../App";
import { FindingsTable } from "../pages/Findings";
import { GraphView } from "../pages/Graph";
import { MigrationView } from "../pages/Migrations";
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
    expect(screen.getByText("Enter the API token under Settings.")).toBeInTheDocument();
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
  it("has a landing page without invented customers or certification claims", () => {
    mockApi({});
    at("/");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/quantum computer could break/);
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
