import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import type { Finding } from "../types";
import { Empty, Load, Page, Tag, Td, Th, useApi, pretty } from "../ui";

const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, UNKNOWN: 3, LOW: 4, INFORMATIONAL: 5 };
// A file that imports a crypto library and does nothing recognised with it: hidden unless asked for.
const IMPORT_ONLY = new Set(["go-import-only", "py-import-only", "java-import-only"]);
const isImportOnly = (f: Finding) => IMPORT_ONLY.has(f.source_evidence.rule_id);
type Key = "algorithm" | "cryptographic_purpose" | "file_path" | "risk_level" | "confidence" | "migration_status";
// Risk comes first: it is what a reader scans for, and it must stay visible on a laptop screen.
const COLUMNS: [Key, string][] = [
  ["risk_level", "Risk"], ["algorithm", "Algorithm"], ["cryptographic_purpose", "Purpose"], ["file_path", "File"],
  ["confidence", "Confidence"], ["migration_status", "Migration status"],
];

/** A file path that wraps after a slash rather than in the middle of a name. */
function PathText({ text }: { text: string }) {
  const parts = text.split("/");
  return <span>{parts.map((p, i) => <span key={i}>{p}{i < parts.length - 1 && <>/<wbr /></>}</span>)}</span>;
}

function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: string[] }) {
  return (
    <label className="text-sm">
      <span className="mb-1 block text-muted">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="rounded-sm border border-line bg-ink px-2 py-1.5">
        <option value="">All</option>
        {options.map((o) => <option key={o} value={o}>{pretty(o)}</option>)}
      </select>
    </label>
  );
}

export function FindingsTable({ items }: { items: Finding[] }) {
  const [q, setQ] = useState("");
  const [risk, setRisk] = useState("");
  const [purpose, setPurpose] = useState("");
  const [status, setStatus] = useState("");
  const [language, setLanguage] = useState("");
  const [showImports, setShowImports] = useState(false);
  const imports = useMemo(() => items.filter(isImportOnly).length, [items]);
  const [sort, setSort] = useState<{ key: Key; asc: boolean }>({ key: "risk_level", asc: true });
  const uniq = (f: (x: Finding) => string) => [...new Set(items.map(f))].sort();

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const out = items.filter((f) => (showImports || !isImportOnly(f)) &&
      (!risk || f.risk_level === risk) && (!purpose || f.cryptographic_purpose === purpose) &&
      (!status || f.migration_status === status) && (!language || f.language === language) &&
      (!needle || [f.algorithm, f.file_path, f.library, f.source_evidence.symbol, f.finding_id, f.repository_name ?? ""].some((v) => v.toLowerCase().includes(needle))));
    const value = (f: Finding) => (sort.key === "risk_level" ? String(RANK[f.risk_level]) : String(f[sort.key]));
    return out.sort((a, b) => value(a).localeCompare(value(b), undefined, { numeric: true }) * (sort.asc ? 1 : -1) || a.file_path.localeCompare(b.file_path) || a.start_line - b.start_line);
  }, [items, q, risk, purpose, status, language, sort, showImports]);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end gap-4">
        <label className="grow text-sm">
          <span className="mb-1 block text-muted">Search algorithm, file, library or id</span>
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} className="w-full rounded-sm border border-line bg-ink px-2.5 py-1.5" />
        </label>
        <Select label="Risk" value={risk} onChange={setRisk} options={uniq((f) => f.risk_level).sort((a, b) => RANK[a] - RANK[b])} />
        <Select label="Purpose" value={purpose} onChange={setPurpose} options={uniq((f) => f.cryptographic_purpose)} />
        <Select label="Status" value={status} onChange={setStatus} options={uniq((f) => f.migration_status)} />
        <Select label="Language" value={language} onChange={setLanguage} options={uniq((f) => f.language)} />
      </div>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-sm text-muted">
        <p aria-live="polite">Showing {rows.length} of {items.length} findings</p>
        {imports > 0 && (
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={showImports} onChange={(e) => setShowImports(e.target.checked)} />
            Show {imports} library import{imports === 1 ? "" : "s"} with no use found
          </label>
        )}
      </div>
      {rows.length === 0 ? <Empty title="No finding matches these filters.">Clear a filter to see more.</Empty> : (
        <div className="overflow-x-auto rounded-md border border-line bg-panel">
          <table>
            <thead>
              <tr>
                <Th>Finding</Th>
                {COLUMNS.map(([key, label]) => (
                  <th key={key} scope="col" aria-sort={sort.key === key ? (sort.asc ? "ascending" : "descending") : "none"}
                    className="border-b border-line px-3 py-2 text-left text-xs font-medium text-muted">
                    <button type="button" onClick={() => setSort({ key, asc: sort.key === key ? !sort.asc : true })} className="font-medium hover:text-text">
                      {label}{sort.key === key ? (sort.asc ? " ▲" : " ▼") : ""}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr key={`${f.scan_run_id}-${f.finding_id}`}>
                  <Td mono><Link className="whitespace-nowrap" to={`/scans/${f.scan_run_id}/findings/${f.finding_id}`}>{f.finding_id}</Link></Td>
                  <Td><Tag value={f.risk_level} /></Td>
                  <Td>{f.algorithm}</Td>
                  <Td>{pretty(f.cryptographic_purpose)}</Td>
                  <Td mono><PathText text={`${f.repository_name ? `${f.repository_name}/` : ""}${f.file_path}:${f.start_line}`} /></Td>
                  <Td>{pretty(f.confidence)}</Td>
                  <Td><Tag value={f.migration_status} /></Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export default function FindingsPage() {
  const [params] = useSearchParams();
  const repository = params.get("repository") ?? undefined;
  const state = useApi(() => api.findings(repository), [repository]);
  return (
    <Page title="Security findings" lead="Findings of the latest completed scan of each repository. Risk levels are baselines until you state data sensitivity and exposure in a report.">
      <Load state={state}>
        {(d) => d.total === 0 ? (
          <Empty title="There are no findings to show.">
            Either no scan has completed, or the scanned code uses none of the patterns Kyberlift recognises. <Link to="/repositories">Go to repositories</Link>.
          </Empty>
        ) : <FindingsTable items={d.items} />}
      </Load>
    </Page>
  );
}
