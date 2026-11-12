import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api";
import { NotAllowed, useCan } from "../auth";
import type { AIExplanation } from "../types";
import { Button, Code, ErrorNote, Load, Page, Panel, Tag, useApi } from "../ui";

/** Optional AI explanation. Shown as plain text, clearly separated from the authoritative assessment. */
export function AIPanel({ scanId, findingId, repositoryId }: { scanId: string; findingId: string; repositoryId?: string }) {
  const allowed = useCan("operator", repositoryId);
  const status = useApi(api.aiStatus);
  const [includeCode, setIncludeCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AIExplanation>();
  const [error, setError] = useState<ApiError>();
  async function ask() {
    setBusy(true);
    setError(undefined);
    try {
      setResult(await api.explain(scanId, findingId, includeCode));
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel title="AI explanation (optional)">
      {error && <ErrorNote error={error} />}
      <Load state={status}>
        {(s) => !allowed ? <NotAllowed need="operator" action="Asking for an AI explanation" /> : !s.configured ? (
          <p className="text-sm text-muted">
            AI is off, so nothing from this repository is sent anywhere. The assessment above is complete without it.
            {s.problems.length > 0 && <> Configuration problem: {s.problems.join(" ")}</>}
          </p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-4">
              <Button kind="quiet" onClick={ask} disabled={busy}>{busy ? "Asking…" : "Ask AI to explain this finding"}</Button>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={includeCode} onChange={(e) => setIncludeCode(e.target.checked)} />
                Include the code excerpt
              </label>
            </div>
            <p className="mt-2 text-sm text-muted">
              Model <Code>{s.model}</Code> via {s.provider}, {s.external ? "an external service" : "running on this machine"}.
              {s.external && !s.allow_code_to_external && " Code is never sent to it: only the finding's metadata is."}
            </p>
            {result && (
              <div className="mt-4 border-t border-line pt-4">
                {result.ai_text ? <p className="whitespace-pre-wrap text-sm">{result.ai_text}</p> : <p className="text-sm text-muted">{result.note}</p>}
                {result.warnings.map((w) => <p key={w} role="alert" className="mt-2 text-sm" style={{ color: "var(--high)" }}>{w}</p>)}
                {result.ai_text && <p className="mt-3 text-xs text-muted">{result.note} Source code sent: {result.code_sent ? "yes" : "no"}.</p>}
              </div>
            )}
          </>
        )}
      </Load>
    </Panel>
  );
}

export default function FindingDetailPage() {
  const { scanId = "", findingId = "" } = useParams();
  const state = useApi(() => api.finding(scanId, findingId), [scanId, findingId]);
  return (
    <Load state={state}>
      {({ finding: f, assessment: a, plan_items, expert_review, excerpt, repository_id }) => (
        <Page title={f.algorithm} lead={<><Code>{f.file_path}:{f.start_line}</Code> in <Link to={`/repositories/${repository_id}`}>this repository</Link></>}
          actions={<div className="flex gap-2"><Tag value={f.risk_level} /><Tag value={f.quantum_relevance} /></div>}>
          <Panel title="Source evidence" aside={<span className="text-xs text-muted">{f.source_evidence.detection_kind.toLowerCase().replace(/_/g, " ")}, confidence {f.confidence.toLowerCase()}</span>}>
            <p className="mb-3 text-sm">Affected API <Code>{f.source_evidence.symbol}</Code> from <Code>{f.library}</Code>, rule <Code>{f.source_evidence.rule_id}</Code></p>
            {excerpt.available ? (
              <pre className="overflow-x-auto rounded-md border border-line bg-ink py-2 font-mono text-[13px] leading-relaxed">
                {excerpt.lines.map((line, i) => {
                  const n = excerpt.start_line + i;
                  const hit = n >= f.start_line && n <= f.end_line;
                  return (
                    <div key={n} className="flex px-3" style={{ background: hit ? "var(--del)" : undefined }}>
                      <span className="w-10 shrink-0 select-none text-right text-muted">{n}</span>
                      <span className="pl-4">{line || " "}</span>
                    </div>
                  );
                })}
              </pre>
            ) : (
              <>
                <pre className="overflow-x-auto rounded-md border border-line bg-ink p-3 font-mono text-[13px]">{f.source_evidence.snippet}</pre>
                <p className="mt-2 text-sm text-muted">Showing the snippet stored with the scan. Surrounding lines are unavailable: {excerpt.reason}.</p>
              </>
            )}
          </Panel>

          <Panel title="Assessment">
            <dl className="grid gap-x-8 gap-y-4 md:grid-cols-2">
              {[["What was found", a.what_was_found], ["What it is used for", a.purpose], ["Why quantum computing matters", a.why_quantum_matters],
                ["Context still needed", a.context_needed], ["Why this risk level", f.risk_rationale], ["Recommended approach", a.migration_approach]].map(([t, d]) => (
                <div key={t}><dt className="text-sm font-medium">{t}</dt><dd className="mt-1 text-sm text-muted">{d}</dd></div>
              ))}
            </dl>
          </Panel>

          <div className="grid gap-x-6 md:grid-cols-2">
            <Panel title="Confidence and limitations">
              <p className="text-sm font-medium">Observed</p>
              <ul className="mb-3 mt-1 list-disc pl-5 text-sm text-muted">{a.facts.map((x) => <li key={x}>{x}</li>)}</ul>
              <p className="text-sm font-medium">Assumed</p>
              {a.assumptions.length ? <ul className="mt-1 list-disc pl-5 text-sm text-muted">{a.assumptions.map((x) => <li key={x}>{x}</li>)}</ul>
                : <p className="mt-1 text-sm text-muted">Nothing was assumed for this finding.</p>}
            </Panel>
            <Panel title="Relevant standards">
              {a.relevant_standards.length ? (
                <ul className="space-y-1.5 text-sm">
                  {a.relevant_standards.map((s) => {
                    const [label, url] = s.split(", http");
                    return <li key={s}>{url ? <a href={`http${url}`}>{label}</a> : s}</li>;
                  })}
                </ul>
              ) : <p className="text-sm text-muted">No standard applies to this finding.</p>}
            </Panel>
          </div>

          <AIPanel scanId={scanId} findingId={findingId} repositoryId={repository_id} />

          <Panel title="Migration options">
            {plan_items.map((p) => (
              <div key={p.recipe_id} className="mb-3">
                <p className="flex flex-wrap items-center gap-2 font-medium">{p.recipe_name} <Tag value={p.state} /></p>
                <p className="mt-1 text-sm text-muted">{p.recommended_change}</p>
                <ul className="mt-2 space-y-1 text-sm">
                  {p.preconditions.map((c) => <li key={c.id} className="flex gap-2"><Tag value={c.status} /><span className="text-muted">{c.detail}</span></li>)}
                </ul>
                <p className="mt-3 text-sm"><Link to={`/migrations?repository=${repository_id}&recipe=${p.recipe_id}`}>Open in the migration planner</Link></p>
              </div>
            ))}
            {expert_review.map((e) => (
              <div key={e.finding_id}>
                <p className="font-medium">No automated recipe. Expert review required.</p>
                <p className="mt-1 text-sm text-muted">{e.reason}</p>
              </div>
            ))}
            {plan_items.length + expert_review.length === 0 && <p className="text-sm text-muted">{a.automation.note}</p>}
          </Panel>
        </Page>
      )}
    </Load>
  );
}
