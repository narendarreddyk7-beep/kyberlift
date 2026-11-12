import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError, download } from "../api";
import { NotAllowed, useCan } from "../auth";
import type { PullRequest, Verification } from "../types";
import { Button, Code, Confirm, Empty, ErrorNote, Load, Page, Panel, Tag, Td, Th, useApi, when } from "../ui";

/** Opening a pull request is the only step that writes anywhere outside Kyberlift, so it asks first. */
export function PullRequestPanel({ v, onOpened, repositoryId }: { v: Verification; onOpened: (pr: PullRequest) => void; repositoryId?: string }) {
  const allowed = useCan("operator", repositoryId);
  const pr = v.pull_request;
  if (pr) {
    return (
      <Panel title="Pull request" aside={<Tag value={pr.state === "OPEN" ? "PREPARED" : pr.state === "MERGED" ? "PASSED" : pr.state === "APPROVED" ? "VERIFIED" : "BLOCKED"} />}>
        <p className="text-sm"><a href={pr.url} rel="noreferrer" target="_blank">{pr.github_repository} #{pr.number}</a> on branch <Code>{pr.branch}</Code>, into <Code>{pr.base_branch}</Code>.</p>
        <p className="mt-2 text-sm text-muted">State on GitHub: {pr.state.toLowerCase()}. Kyberlift records reviews and merges reported by GitHub; it never merges itself.</p>
      </Panel>
    );
  }
  if (v.status !== "PASSED") {
    return <Panel title="Pull request"><p className="text-sm text-muted">Only a passed verification can become a pull request.</p></Panel>;
  }
  return <Panel title="Pull request">{allowed ? <OpenPullRequest v={v} onOpened={onOpened} /> : <NotAllowed need="operator" action="Opening a pull request" />}</Panel>;
}

/** Talks to GitHub only when there is something to open. */
function OpenPullRequest({ v, onOpened }: { v: Verification; onOpened: (pr: PullRequest) => void }) {
  const status = useApi(api.githubStatus);
  const [repos, setRepos] = useState<string[]>();
  const [repo, setRepo] = useState("");
  const [draft, setDraft] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();

  async function loadRepos() {
    setError(undefined);
    try {
      const list = await api.githubRepositories();
      setRepos(list);
      setRepo(list[0] ?? "");
    } catch (e) {
      setError(e as ApiError);
    }
  }
  async function open() {
    setAsking(false);
    setBusy(true);
    setError(undefined);
    try {
      onOpened(await api.openPullRequest(v.migration_id, v.id, repo, draft));
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {asking && (
        <Confirm title={`Open a pull request on ${repo}?`} action="Open pull request" onCancel={() => setAsking(false)} onConfirm={open}
          body={<>
            <p>Kyberlift will create a new branch with one commit containing the verified change and its tests, then open a pull request against the default branch.</p>
            <p className="mt-2">It refuses if the code on GitHub differs from what was verified. Nothing is merged and no existing branch is changed.</p>
          </>} />
      )}
      {error && <ErrorNote error={error} />}
      <Load state={status}>
        {(s) => !s.configured ? (
          <p className="text-sm text-muted">
            GitHub is not connected. Create a GitHub App, then start the API with <Code>KYBERLIFT_GITHUB_APP_ID</Code> and{" "}
            <Code>KYBERLIFT_GITHUB_PRIVATE_KEY_FILE</Code>. The steps are in <Code>docs/security/github-app.md</Code>.
          </p>
        ) : repos === undefined ? (
          <Button kind="quiet" onClick={loadRepos}>Choose a GitHub repository</Button>
        ) : repos.length === 0 ? (
          <p className="text-sm text-muted">The GitHub App has not been granted any repository. Add one in the app's installation settings on GitHub.</p>
        ) : (
          <div className="flex flex-wrap items-end gap-4">
            <label className="text-sm"><span className="mb-1 block text-muted">Repository</span>
              <select value={repo} onChange={(e) => setRepo(e.target.value)} className="rounded-sm border border-line bg-ink px-2 py-1.5">
                {repos.map((r) => <option key={r} value={r}>{r}</option>)}
              </select></label>
            <label className="flex items-center gap-2 pb-1.5 text-sm"><input type="checkbox" checked={draft} onChange={(e) => setDraft(e.target.checked)} /> Open as draft</label>
            <Button onClick={() => setAsking(true)} disabled={busy || !repo}>{busy ? "Opening…" : "Open pull request"}</Button>
          </div>
        )}
      </Load>
    </>
  );
}

export function VerificationsPage() {
  const state = useApi(api.verifications);
  return (
    <Page title="Verification results" lead="Each row is one real run: the patch was applied to a private copy, built and tested. Passed means every required step ran and passed.">
      <Load state={state}>
        {(list) => list.length === 0 ? (
          <Empty title="No verification has been run.">Preview a migration in the <Link to="/migrations">migration planner</Link>, then approve and verify it.</Empty>
        ) : (
          <div className="overflow-x-auto rounded-md border border-line bg-panel">
            <table>
              <thead><tr><Th>Executed</Th><Th>Status</Th><Th>Recipe</Th><Th>Summary</Th></tr></thead>
              <tbody>
                {list.map((v) => (
                  <tr key={v.id}><Td><Link to={`/verifications/${v.id}`}>{when(v.executed_at)}</Link></Td><Td><Tag value={v.status} /></Td><Td mono>{v.recipe_id}</Td><Td>{v.summary}</Td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Load>
    </Page>
  );
}

export function VerificationPage() {
  const { id = "" } = useParams();
  const state = useApi(() => api.verification(id), [id]);
  async function save(evidenceId: string) {
    const e = await api.evidence(evidenceId);
    download(e.name.split("/").pop() ?? "evidence.txt", e.content, "text/plain");
  }
  return (
    <Load state={state}>
      {(v) => {
        const d = v.verification;
        const failed = d.steps.filter((s) => s.status === "FAILED");
        const build = d.steps.filter((s) => ["baseline-build", "build", "vet", "format"].includes(s.name));
        return (
          <Page title="Verification result" lead={d.summary} actions={<Tag value={v.status} />}>
            <p className="mb-5 text-sm"><Link to={`/migrations/${v.migration_id}`}>Back to the migration and its diff</Link></p>
            <PullRequestPanel v={v} onOpened={() => state.reload()} repositoryId={v.repository_id} />
            {failed.length > 0 && (
              <Panel title="Failed checks">
                {failed.map((s) => (
                  <div key={s.name} className="mb-3"><p className="font-medium">{s.name}: {s.detail}</p>
                    {s.output_tail && <pre className="mt-2 max-h-64 overflow-auto rounded-md border border-line bg-ink p-3 font-mono text-[12.5px]">{s.output_tail}</pre>}</div>
                ))}
              </Panel>
            )}
            <Panel title="Compilation results">
              {build.length === 0 ? <p className="text-sm text-muted">Nothing was compiled: {d.blocked_reason ?? "the run stopped earlier"}.</p> : (
                <ul className="space-y-1.5 text-sm">{build.map((s) => <li key={s.name} className="flex gap-2"><Tag value={s.status} /><span><span className="font-medium">{s.name}</span> <span className="text-muted">{s.detail}</span></span></li>)}</ul>
              )}
            </Panel>
            <Panel title="All steps">
              <div className="overflow-x-auto">
                <table>
                  <thead><tr><Th>Step</Th><Th>Status</Th><Th>Detail</Th><Th>Seconds</Th></tr></thead>
                  <tbody>{d.steps.map((s) => <tr key={s.name}><Td mono>{s.name}{s.required ? "" : " (optional)"}</Td><Td><Tag value={s.status} /></Td><Td>{s.detail}</Td><Td>{s.duration_seconds ?? ""}</Td></tr>)}</tbody>
                </table>
              </div>
            </Panel>
            <Panel title="Test results">
              {d.migration_tests.length === 0 ? <p className="text-sm text-muted">No generated test was run.</p> : (
                <>
                  <ul className="space-y-1 text-sm">{d.migration_tests.map((t) => <li key={t.name} className="flex gap-2"><Tag value={t.outcome === "pass" ? "PASSED" : t.outcome === "fail" ? "FAILED" : "NOT_RUN"} /><span className="font-mono text-[13px]">{t.name}</span></li>)}</ul>
                  <p className="mt-3 text-sm text-muted">
                    On the original source, {d.baseline_generated_tests.filter((t) => t.outcome === "fail").length} of these tests fail. That is expected: it shows they measure the change.
                  </p>
                </>
              )}
              {Object.keys(d.snapshot_differences).length > 0 && (
                <p className="mt-3 text-sm text-muted">Settings that differ before and after: {Object.entries(d.snapshot_differences).map(([k, vals]) => `${k.split(":").pop()} (${vals.join(", ")})`).join("; ")}.</p>
              )}
            </Panel>
            <div className="grid gap-x-6 md:grid-cols-2">
              <Panel title="Environment">
                <dl className="space-y-2 text-sm">
                  <div><dt className="font-medium">Go toolchain</dt><dd className="text-muted">{d.environment.go_version ?? "not found"} {d.environment.goos_goarch}</dd></div>
                  <div><dt className="font-medium">Trusted fixture</dt><dd className="text-muted">{d.environment.trusted_fixture ?? "none: execution was not allowed"}</dd></div>
                  <div><dt className="font-medium">Isolation</dt><dd className="text-muted">{d.environment.isolation}</dd></div>
                  <div><dt className="font-medium">Patch sha256</dt><dd className="break-all font-mono text-[12.5px] text-muted">{d.patch_sha256}</dd></div>
                </dl>
              </Panel>
              <Panel title="Rollback and limitations">
                <p className="text-sm text-muted">The rollback diff is among the evidence files below. Apply it with <Code>git apply rollback.diff</Code> to undo the change.</p>
                <ul className="mt-3 list-disc pl-5 text-sm text-muted">{d.compatibility_limitations.map((x) => <li key={x}>{x}</li>)}</ul>
              </Panel>
            </div>
            <Panel title="Evidence artifacts">
              <div className="overflow-x-auto">
                <table>
                  <thead><tr><Th>File</Th><Th>sha256</Th><Th>Download</Th></tr></thead>
                  <tbody>{v.evidence.map((e) => <tr key={e.id}><Td mono>{e.name}</Td><Td mono>{e.sha256.slice(0, 24)}…</Td><Td><Button kind="quiet" onClick={() => save(e.id)}>Download</Button></Td></tr>)}</tbody>
                </table>
              </div>
            </Panel>
          </Page>
        );
      }}
    </Load>
  );
}
