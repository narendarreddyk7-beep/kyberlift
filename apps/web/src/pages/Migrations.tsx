import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError, awaitJob, jobLabel } from "../api";
import { NotAllowed, useCan } from "../auth";
import type { Migration } from "../types";
import { Button, Code, Confirm, Diff, Empty, ErrorNote, Load, Page, Panel, Tag, Td, Th, useApi, when } from "../ui";
import { WithRepository } from "./pick";

function List({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return <div className="mb-4"><p className="text-sm font-medium">{title}</p><ul className="mt-1 list-disc pl-5 text-sm text-muted">{items.map((x) => <li key={x}>{x}</li>)}</ul></div>;
}

function Planner({ repositoryId, scanId }: { repositoryId: string; scanId: string }) {
  const [params] = useSearchParams();
  const plan = useApi(() => api.plan(scanId), [scanId]);
  const recipes = useApi(api.recipes);
  const [busy, setBusy] = useState("");
  const [progress, setProgress] = useState("");
  const [error, setError] = useState<ApiError>();
  const navigate = useNavigate();
  const canPreview = useCan("operator", repositoryId);

  async function preview(recipeId: string) {
    setBusy(recipeId);
    setError(undefined);
    try {
      const job = await awaitJob(await api.preview(repositoryId, recipeId), (j) => setProgress(jobLabel(j)));
      navigate(`/migrations/${job.result_id}`);
    } catch (err) {
      setError(err as ApiError);
      setBusy("");
      setProgress("");
    }
  }

  return (
    <Load state={plan}>
      {(p) => (
        <>
          {error && <ErrorNote error={error} />}
          <p className="mb-4 text-sm text-muted">Plan <Code>{p.plan_id}</Code> from the latest scan. {p.notice}</p>
          {p.items.length === 0 && p.expert_review.length === 0 && <Empty title="Nothing in this repository needs a migration plan." />}
          {recipes.data?.filter((r) => p.items.some((i) => i.recipe_id === r.recipe_id)).map((r) => {
            const items = p.items.filter((i) => i.recipe_id === r.recipe_id);
            const ready = items.filter((i) => i.state === "READY_FOR_REVIEW").length;
            return (
              <Panel key={r.recipe_id} title={r.name} aside={!canPreview ? <NotAllowed need="operator" action="Previewing" /> :
                <Button onClick={() => preview(r.recipe_id)} disabled={!!busy || ready === 0}
                  title={ready === 0 ? "No finding is ready for this recipe; see the reasons below." : undefined}>
                  {busy === r.recipe_id ? progress || "Preparing preview…" : `Preview the diff for ${ready} finding${ready === 1 ? "" : "s"}`}
                </Button>}>
                <p className={`text-sm text-muted ${params.get("recipe") === r.recipe_id ? "font-medium" : ""}`}>{r.transformation.summary}</p>
                {items.map((i) => (
                  <div key={i.finding_id} className="mt-4 border-t border-line pt-4">
                    <p className="flex flex-wrap items-center gap-2"><Code>{i.file_path}:{i.start_line}</Code> {i.algorithm} <Tag value={i.state} /></p>
                    <ul className="mt-2 space-y-1 text-sm">
                      {i.preconditions.map((c) => <li key={c.id} className="flex gap-2"><Tag value={c.status} /><span className="text-muted">{c.detail}</span></li>)}
                    </ul>
                    <p className="mt-2 text-sm text-muted">Affected files: {i.affected_files.map((f) => <Code key={f}>{f}</Code>)}</p>
                  </div>
                ))}
                <div className="mt-5 border-t border-line pt-4">
                  <List title="Tests that must pass" items={items[0].tests_required} />
                  <List title="Compatibility concerns" items={items[0].dependencies_on_other_systems} />
                  <List title="Limitations" items={items[0].risks_and_limitations} />
                </div>
              </Panel>
            );
          })}
          {p.expert_review.length > 0 && (
            <Panel title="Expert review required">
              <p className="mb-3 text-sm text-muted">No automated recipe exists for these findings. Kyberlift will not propose a change.</p>
              <div className="overflow-x-auto">
                <table>
                  <thead><tr><Th>Location</Th><Th>Algorithm</Th><Th>Risk</Th><Th>Suggested direction</Th></tr></thead>
                  <tbody>
                    {p.expert_review.map((e) => (
                      <tr key={e.finding_id}><Td mono>{e.file_path}:{e.start_line}</Td><Td>{e.algorithm}</Td><Td><Tag value={e.risk_level} /></Td><Td>{e.suggested_direction}</Td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}
        </>
      )}
    </Load>
  );
}

export function PlannerPage() {
  const history = useApi(api.migrations);
  return (
    <Page title="Migration planner" lead="Review what Kyberlift can change, why, and under which preconditions. A preview changes nothing in your repository.">
      <WithRepository>{(repo, scanId) => <Planner key={scanId} repositoryId={repo.id} scanId={scanId} />}</WithRepository>
      {history.data && history.data.length > 0 && (
        <Panel title="Earlier previews">
          <div className="overflow-x-auto">
            <table>
              <thead><tr><Th>Created</Th><Th>Repository</Th><Th>Recipe</Th><Th>State</Th><Th>Verification</Th></tr></thead>
              <tbody>
                {history.data.map((m) => (
                  <tr key={m.id}>
                    <Td><Link to={`/migrations/${m.id}`}>{when(m.created_at)}</Link></Td><Td>{m.repository_name}</Td><Td mono>{m.recipe_id}</Td>
                    <Td><Tag value={m.status === "PREPARED" ? m.state : m.status} /></Td>
                    <Td>{m.latest_verification ? <Link to={`/verifications/${m.latest_verification.id}`}><Tag value={m.latest_verification.status} /></Link> : "Not run"}</Td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </Page>
  );
}

export function MigrationView({ m, onVerify, busy, progress = "" }: { m: Migration; onVerify: () => void; busy: boolean; progress?: string }) {
  const [asking, setAsking] = useState(false);
  const p = m.patch;
  const allowed = useCan("operator", m.repository_id);
  const canVerify = p.status === "PREPARED" && m.verification_ids.length === 0;
  return (
    <>
      {asking && (
        <Confirm title="Approve this plan and run verification?" action="Approve and verify"
          onCancel={() => setAsking(false)} onConfirm={() => { setAsking(false); onVerify(); }}
          body={<>
            <p>You are approving plan <Code>{m.plan_id}</Code>. Kyberlift will prepare the patch shown here on a private copy and build and test it.</p>
            <p className="mt-2">Your repository is not modified. Kyberlift's own example fixtures are built and tested directly; any other repository only inside the verification sandbox, and is reported as blocked when no sandbox is configured.</p>
          </>} />
      )}
      {p.status === "NO_CHANGES" && <Empty title="No change is proposed.">No finding was ready for this recipe. The reasons are listed below.</Empty>}
      {p.status === "FAILED" && <Empty title="No patch was produced because an engine check failed." />}
      {p.applied.length > 0 && (
        <Panel title="Proposed changes" aside={canVerify
          ? !allowed ? <NotAllowed need="operator" action="Approving" /> : <Button onClick={() => setAsking(true)} disabled={busy}>{busy ? progress || "Verifying…" : "Approve plan and verify"}</Button>
          : m.verification_ids[0] && <Link to={`/verifications/${m.verification_ids[0]}`}>See verification result</Link>}>
          {p.applied.map((a) => (
            <div key={a.finding_id} className="mb-3 text-sm">
              <p><Code>{a.finding_location}</Code> {a.summary}</p>
              <p className="mt-1 text-muted">Before: {a.before}. After: {a.after}.</p>
              <p className="mt-1 text-muted">{a.reason}</p>
            </div>
          ))}
          <Diff text={p.diff} />
          <p className="mt-3 text-sm text-muted">{p.notice}</p>
        </Panel>
      )}
      {p.skipped.length > 0 && (
        <Panel title="Not changed">
          {p.skipped.map((s) => (
            <div key={s.finding_id} className="mb-2 text-sm"><p className="flex gap-2"><Code>{s.file_path}:{s.start_line}</Code><Tag value={s.state} /></p>
              <ul className="mt-1 list-disc pl-5 text-muted">{s.reasons.map((r) => <li key={r}>{r}</li>)}</ul></div>
          ))}
        </Panel>
      )}
      {p.checks.length > 0 && (
        <Panel title="Engine checks (static; nothing was compiled or run)">
          <ul className="space-y-1.5 text-sm">{p.checks.map((c) => <li key={c.name} className="flex gap-2"><Tag value={c.status} /><span><span className="font-medium">{c.name}</span> <span className="text-muted">{c.detail}</span></span></li>)}</ul>
        </Panel>
      )}
      {(p.generated_tests.length > 0 || p.tests_not_generated.length > 0) && (
        <Panel title="Required tests generated for this change">
          {p.generated_tests.map((g) => (
            <div key={g.path} className="text-sm"><Code>{g.path}</Code>
              {g.targets.map((t) => (
                <div key={t.name} className="mt-2"><p className="font-medium">{t.name}, tested as TLS {t.role}</p>
                  <ul className="mt-1 list-disc pl-5 text-muted">{t.cases.map((c) => <li key={c.name}><span className="font-mono text-[13px]">{c.name}</span>: {c.covers}</li>)}</ul></div>
              ))}
            </div>
          ))}
          <List title="No test could be generated for" items={p.tests_not_generated} />
        </Panel>
      )}
      {p.applied.length > 0 && (
        <Panel title="Before you rely on this change">
          <List title="Verification required" items={p.verification_requirements} />
          <List title="Compatibility concerns" items={p.compatibility_warnings} />
          <List title="Limitations" items={p.limitations} />
          <p className="text-sm font-medium">Rollback</p><p className="mt-1 text-sm text-muted">{p.rollback_instructions}</p>
        </Panel>
      )}
    </>
  );
}

export function MigrationPage() {
  const { id = "" } = useParams();
  const state = useApi(() => api.migration(id), [id]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState<ApiError>();
  const navigate = useNavigate();
  async function verify(m: Migration) {
    setBusy(true);
    setError(undefined);
    try {
      // Verification builds and tests the code, so it can take a while; the job reports each step.
      const job = await awaitJob(await api.verify(m.id, m.plan_id), (j) => setProgress(jobLabel(j)));
      navigate(`/verifications/${job.result_id}`);
    } catch (err) {
      setError(err as ApiError);
      setBusy(false);
      setProgress("");
    }
  }
  return (
    <Load state={state}>
      {(m) => (
        <Page title="Migration preview" lead={<>Recipe <Code>{m.recipe_id}</Code>, plan <Code>{m.plan_id}</Code>, created {when(m.created_at)}</>}
          actions={<Tag value={m.patch.status === "PREPARED" ? m.state : m.patch.status} />}>
          {error && <ErrorNote error={error} />}
          <MigrationView m={m} onVerify={() => verify(m)} busy={busy} progress={progress} />
        </Page>
      )}
    </Load>
  );
}
