import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, ApiError, awaitJob, download, jobLabel } from "../api";
import { NotAllowed, useCan } from "../auth";
import { Button, Code, Empty, ErrorNote, Load, Page, Panel, Tag, Td, Th, useApi, when } from "../ui";

export function RepositoriesPage() {
  const repos = useApi(api.repositories);
  const settings = useApi(api.settings);
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();
  const isAdmin = useCan("admin");
  const pathProblem = path && !path.startsWith("/") && !/^[A-Za-z]:\\/.test(path) ? "Enter an absolute path." : "";

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim() || !path.trim() || pathProblem) return;
    setBusy(true);
    setError(undefined);
    try {
      const r = await api.registerRepository(name.trim(), path.trim());
      navigate(`/repositories/${r.id}`);
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Page title="Repositories" lead="A repository is a directory on the machine that runs the API. It must be inside an approved workspace.">
      {isAdmin ? <Panel title="Register a local repository">
        <form onSubmit={submit} className="grid gap-4 sm:grid-cols-[1fr_2fr_auto] sm:items-end">
          <label className="block text-sm">
            <span className="mb-1 block font-medium">Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200}
              className="w-full rounded-sm border border-line bg-ink px-2.5 py-1.5" />
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium">Directory path</span>
            <input value={path} onChange={(e) => setPath(e.target.value)} required aria-invalid={!!pathProblem} aria-describedby="path-help"
              className="w-full rounded-sm border border-line bg-ink px-2.5 py-1.5 font-mono text-[13px]" />
          </label>
          <Button type="submit" disabled={busy || !name.trim() || !path.trim() || !!pathProblem}>{busy ? "Registering…" : "Register repository"}</Button>
        </form>
        <p id="path-help" className="mt-2 text-sm text-muted">
          {pathProblem || (settings.data ? (settings.data.approved_workspaces.length
            ? <>Approved workspaces: {settings.data.approved_workspaces.map((w) => <Code key={w}>{w}</Code>)}</>
            : "No workspace is approved, so nothing can be registered. Set KYBERLIFT_WORKSPACES and restart the API.") : "")}
        </p>
        {error && <div className="mt-3"><ErrorNote error={error} /></div>}
      </Panel> : <p className="mb-6 text-sm text-muted">These are the repositories you have access to. Only an admin can register new ones.</p>}
      <Load state={repos}>
        {(list) => list.length === 0 ? (isAdmin
          ? <Empty title="No repository is registered yet.">Use the form above. The bundled examples are a good first choice.</Empty>
          : <Empty title="You have no repository yet.">Ask an admin to give you access to one.</Empty>) : (
          <div className="overflow-x-auto rounded-md border border-line bg-panel">
            <table>
              <thead><tr><Th>Name</Th><Th>Path</Th><Th>Scans</Th><Th>Registered</Th></tr></thead>
              <tbody>
                {list.map((r) => (
                  <tr key={r.id}>
                    <Td><Link to={`/repositories/${r.id}`}>{r.name}</Link></Td>
                    <Td mono>{r.path}</Td>
                    <Td>{r.scan_count}</Td>
                    <Td>{when(r.created_at)}</Td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Load>
    </Page>
  );
}

export function RepositoryPage() {
  const { id = "" } = useParams();
  const repo = useApi(() => api.repository(id), [id]);
  const scans = useApi(() => api.scans(id), [id]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [progress, setProgress] = useState("");
  const canScan = useCan("operator", id);

  async function scan() {
    setBusy(true);
    setError(undefined);
    try {
      // The scan runs in a background worker; follow the job rather than holding the request open.
      await awaitJob(await api.startScan(id), (j) => setProgress(jobLabel(j)));
      scans.reload();
      repo.reload();
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
      setProgress("");
    }
  }
  async function exportFindings(scanId: string) {
    try {
      download(`findings-${scanId.slice(0, 8)}.json`, JSON.stringify(await api.scanResult(scanId), null, 2));
    } catch (err) {
      setError(err as ApiError);
    }
  }

  return (
    <Load state={repo}>
      {(r) => (
        <Page title={r.name} lead={<Code>{r.path}</Code>}
          actions={canScan ? <Button onClick={scan} disabled={busy}>{busy ? progress || "Scanning…" : "Start a scan"}</Button> : undefined}>
          {!canScan && <div className="mb-4"><NotAllowed need="operator" action="Scanning" /></div>}
          {error && <ErrorNote error={error} />}
          <p className="mb-5 flex flex-wrap gap-x-5 gap-y-1 text-sm">
            <Link to={`/findings?repository=${r.id}`}>Findings of the latest scan</Link>
            <Link to={`/migrations?repository=${r.id}`}>Plan a migration</Link>
            <Link to={`/graph?repository=${r.id}`}>Usage graph</Link>
            <Link to={`/reports?repository=${r.id}`}>Reports and CBOM</Link>
          </p>
          <Panel title="Scan history">
            <Load state={scans}>
              {(list) => list.length === 0 ? <Empty title="This repository has not been scanned.">Start a scan to see its cryptographic usage.</Empty> : (
                <div className="overflow-x-auto">
                  <table>
                    <thead><tr><Th>Started</Th><Th>Status</Th><Th>Files scanned</Th><Th>Findings</Th><Th>Export</Th></tr></thead>
                    <tbody>
                      {list.map((s) => (
                        <tr key={s.id}>
                          <Td>{when(s.started_at)}</Td>
                          <Td><Tag value={s.status} />{s.error && <span className="ml-2 text-sm text-muted">{s.error}</span>}</Td>
                          <Td>{String(s.stats.files_scanned ?? "")}</Td>
                          <Td>{s.findings_total}</Td>
                          <Td>{s.status === "COMPLETED" && <Button kind="quiet" onClick={() => exportFindings(s.id)}>Findings JSON</Button>}</Td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Load>
          </Panel>
        </Page>
      )}
    </Load>
  );
}
