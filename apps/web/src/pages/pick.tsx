// Shared "which repository" selector for pages that work on a repository's latest scan.
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import type { Repository } from "../types";
import { Empty, Load, useApi } from "../ui";
import type { ReactNode } from "react";

export function WithRepository({ children }: { children: (repo: Repository, scanId: string) => ReactNode }) {
  const [params, setParams] = useSearchParams();
  const state = useApi(api.repositories);
  return (
    <Load state={state}>
      {(repos) => {
        if (repos.length === 0) return <Empty title="No repository is registered yet."><Link to="/repositories">Register a repository</Link> first.</Empty>;
        const repo = repos.find((r) => r.id === params.get("repository")) ?? repos[0];
        return (
          <>
            <label className="mb-5 block text-sm">
              <span className="mb-1 block text-muted">Repository</span>
              <select value={repo.id} onChange={(e) => { params.set("repository", e.target.value); setParams(params, { replace: true }); }}
                className="rounded-sm border border-line bg-ink px-2 py-1.5">
                {repos.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </label>
            {repo.last_scan_id ? children(repo, repo.last_scan_id)
              : <Empty title={`${repo.name} has not been scanned.`}><Link to={`/repositories/${repo.id}`}>Open the repository</Link> and start a scan.</Empty>}
          </>
        );
      }}
    </Load>
  );
}
