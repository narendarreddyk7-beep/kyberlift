import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, download } from "../api";
import { Button, ErrorNote, Page, Panel, Tag, useApi } from "../ui";
import { WithRepository } from "./pick";

function Exports({ name, repositoryId, scanId }: { name: string; repositoryId: string; scanId: string }) {
  const [sensitivity, setSensitivity] = useState("");
  const [exposure, setExposure] = useState("");
  const [error, setError] = useState<ApiError>();
  const [done, setDone] = useState("");
  const migrations = useApi(api.migrations);
  const ctx = { data_sensitivity: sensitivity || undefined, exposure: exposure || undefined };
  const mine = migrations.data?.filter((m) => m.repository_name === name) ?? [];

  async function save(label: string, file: string, load: () => Promise<unknown>, type = "application/json") {
    setError(undefined);
    try {
      const data = await load();
      download(file, typeof data === "string" ? data : JSON.stringify(data, null, 2), type);
      setDone(`${label} downloaded as ${file}`);
    } catch (err) {
      setError(err as ApiError);
    }
  }
  const rows: [string, string, () => void][] = [
    ["Findings (JSON)", "Every finding of the latest scan with its source evidence.", () => save("Findings", `${name}-findings.json`, () => api.scanResult(scanId))],
    ["CycloneDX 1.7 CBOM", "Cryptographic bill of materials, validated against the official schema before download.", () => save("CBOM", `${name}.cdx.json`, () => api.cbom(scanId))],
    ["Migration plan (JSON)", "Planned changes, preconditions and items that need expert review.", () => save("Migration plan", `${name}-plan.json`, () => api.plan(scanId))],
    ["Summary report (Markdown)", "Risk assessment using the context chosen below.", () => save("Summary report", `${name}-report.md`, () => api.reportMarkdown(scanId, ctx), "text/markdown")],
    ["Summary report (JSON)", "The same report as structured data.", () => save("Summary report", `${name}-report.json`, () => api.report(scanId, ctx))],
  ];
  return (
    <>
      {error && <ErrorNote error={error} />}
      <Panel title="Context for the summary report">
        <div className="flex flex-wrap gap-5">
          {[["Data sensitivity", sensitivity, setSensitivity, ["public", "internal", "confidential", "long_lived_secret"]] as const,
            ["Network exposure", exposure, setExposure, ["local", "internal", "internet"]] as const].map(([label, value, set, options]) => (
            <label key={label} className="text-sm"><span className="mb-1 block text-muted">{label}</span>
              <select value={value} onChange={(e) => set(e.target.value)} className="rounded-sm border border-line bg-ink px-2 py-1.5">
                <option value="">Not stated</option>{options.map((o) => <option key={o} value={o}>{o.replace(/_/g, " ")}</option>)}
              </select></label>
          ))}
        </div>
        <p className="mt-3 max-w-[70ch] text-sm text-muted">Kyberlift never guesses these. Without them, risk levels are baselines and the report says what is missing.</p>
      </Panel>
      <Panel title="Exports from the latest scan">
        <ul className="divide-y divide-[var(--line)]">
          {rows.map(([label, what, run]) => (
            <li key={label} className="flex flex-wrap items-center justify-between gap-3 py-3">
              <div><p className="font-medium">{label}</p><p className="text-sm text-muted">{what}</p></div>
              <Button kind="quiet" onClick={run}>Download</Button>
            </li>
          ))}
        </ul>
        <p role="status" className="mt-2 min-h-5 text-sm text-muted">{done}</p>
      </Panel>
      <Panel title="Verification evidence">
        {mine.filter((m) => m.latest_verification).length === 0 ? (
          <p className="text-sm text-muted">No verification has been run for this repository. Evidence appears here after you <Link to={`/migrations?repository=${repositoryId}`}>preview and verify a migration</Link>.</p>
        ) : (
          <ul className="space-y-2 text-sm">
            {mine.filter((m) => m.latest_verification).map((m) => (
              <li key={m.id} className="flex flex-wrap items-center gap-3"><Tag value={m.latest_verification!.status} /><span className="font-mono text-[13px]">{m.recipe_id}</span>
                <Link to={`/verifications/${m.latest_verification!.id}`}>Open the result and download its evidence files</Link></li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}

export default function ReportsPage() {
  return (
    <Page title="Reports and CBOM" lead="Files are generated from stored scan results when you ask for them and downloaded by your browser.">
      <WithRepository>{(repo, scanId) => <Exports key={scanId} name={repo.name} repositoryId={repo.id} scanId={scanId} />}</WithRepository>
    </Page>
  );
}
