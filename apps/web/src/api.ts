// Typed client for the Kyberlift API. Accounts use an HttpOnly session cookie that scripts cannot read.
// The optional API token lives in sessionStorage only (cleared when the tab closes) and is never
// written into the page or the URL. Every request carries X-Kyberlift-Request, which the server
// requires for changes: a cross-site page cannot add it without a CORS preflight, which is refused.
import type * as T from "./types";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

const TOKEN_KEY = "kyberlift.token";
export const getToken = (): string => {
  try { return sessionStorage.getItem(TOKEN_KEY) ?? ""; } catch { return ""; }
};
export const setToken = (t: string): void => {
  try { t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY); } catch { /* storage unavailable */ }
};

/** Fired when the API answers 401, so the app can show the sign-in page. */
export const SIGNED_OUT_EVENT = "kyberlift:signed-out";

async function request<R>(path: string, init: RequestInit = {}, text = false): Promise<R> {
  const headers: Record<string, string> = { Accept: "application/json", "X-Kyberlift-Request": "1" };
  if (init.body) headers["Content-Type"] = "application/json";
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, { ...init, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "unreachable", "The Kyberlift API is not reachable. Start it with `make api` and reload.");
  }
  if (!res.ok) {
    let code = "http_error";
    let message = `The API answered with status ${res.status}.`;
    try {
      const body = await res.json();
      if (body?.error?.message) ({ code, message } = body.error);
    } catch { /* not JSON */ }
    if (res.status === 401 && !path.startsWith("/auth/")) window.dispatchEvent(new Event(SIGNED_OUT_EVENT));
    throw new ApiError(res.status, code, message);
  }
  return (text ? res.text() : res.json()) as Promise<R>;
}

const post = <R,>(path: string, body: unknown) => request<R>(path, { method: "POST", body: JSON.stringify(body) });
const qs = (p: Record<string, string | undefined>) => {
  const s = new URLSearchParams(Object.entries(p).filter((e): e is [string, string] => !!e[1])).toString();
  return s ? `?${s}` : "";
};

export const api = {
  me: async (): Promise<T.Me> => {
    const m = await request<Partial<T.Me> & { authenticated: boolean; mode: T.Me["mode"] }>("/auth/me");
    return { name: "", role: "viewer", repositories: {}, ...m };
  },
  login: (username: string, password: string) => post<{ authenticated: boolean }>("/auth/login", { username, password }),
  logout: () => post<{ authenticated: boolean }>("/auth/logout", {}),
  health: () => request<{ status: string; version: string; database: string; authentication: string }>("/health"),
  dashboard: () => request<T.Dashboard>("/dashboard"),
  repositories: () => request<T.Repository[]>("/repositories"),
  repository: (id: string) => request<T.Repository>(`/repositories/${id}`),
  registerRepository: (name: string, path: string) => post<T.Repository>("/repositories", { name, path }),
  scans: (repositoryId?: string) => request<T.Scan[]>(`/scans${qs({ repository_id: repositoryId })}`),
  startScan: (repositoryId: string) => post<T.Job>("/scans", { repository_id: repositoryId }),
  job: (id: string) => request<T.Job>(`/jobs/${id}`),
  findings: (repositoryId?: string) => request<{ total: number; items: T.Finding[] }>(`/findings${qs({ repository_id: repositoryId })}`),
  finding: (scanId: string, findingId: string) => request<T.FindingDetail>(`/scans/${scanId}/findings/${findingId}`),
  graph: (scanId: string) => request<T.Graph>(`/scans/${scanId}/graph`),
  plan: (scanId: string) => request<T.Plan>(`/scans/${scanId}/plan`),
  recipes: () => request<T.Recipe[]>("/recipes"),
  migrations: () => request<T.MigrationSummary[]>("/migrations"),
  migration: (id: string) => request<T.Migration>(`/migrations/${id}`),
  preview: (repositoryId: string, recipeId: string) => post<T.Job>("/migrations/preview", { repository_id: repositoryId, recipe_id: recipeId }),
  verify: (migrationId: string, planId: string) => post<T.Job>(`/migrations/${migrationId}/verify`, { approve_plan_id: planId }),
  verifications: () => request<T.VerificationSummary[]>("/verifications"),
  verification: (id: string) => request<T.Verification>(`/verifications/${id}`),
  evidence: (id: string) => request<{ name: string; content: string; sha256: string }>(`/evidence/${id}`),
  settings: () => request<T.Settings>("/settings"),
  aiStatus: () => request<T.AIStatus>("/ai/status"),
  explain: (scanId: string, findingId: string, includeCode: boolean) =>
    post<T.AIExplanation>("/ai/explain", { scan_id: scanId, finding_id: findingId, include_code: includeCode }),
  githubStatus: () => request<T.GitHubStatus>("/github/status"),
  githubRepositories: () => request<string[]>("/github/repositories"),
  openPullRequest: (migrationId: string, verificationId: string, repository: string, draft: boolean) =>
    post<T.PullRequest>(`/migrations/${migrationId}/pull-request`, { verification_id: verificationId, github_repository: repository, approve: true, draft }),
  scanResult: (scanId: string) => request<unknown>(`/scans/${scanId}/result`),
  cbom: (scanId: string) => request<unknown>(`/scans/${scanId}/cbom`),
  report: (scanId: string, ctx: Record<string, string | undefined>) => request<unknown>(`/scans/${scanId}/report${qs(ctx)}`),
  reportMarkdown: (scanId: string, ctx: Record<string, string | undefined>) => request<string>(`/scans/${scanId}/report.md${qs(ctx)}`, {}, true),
};

/** Offer generated content as a file download (no data leaves the browser). */
export function download(name: string, content: string, type = "application/json"): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** Scans, previews and verifications run in a background worker, so the browser follows the job
 * rather than holding a request open. Resolves with the finished job, or throws the job's error. */
export async function awaitJob(start: T.Job, onProgress?: (job: T.Job) => void, intervalMs = 700): Promise<T.Job> {
  let job = start;
  onProgress?.(job);
  while (job.status === "QUEUED" || job.status === "RUNNING") {
    await new Promise((r) => setTimeout(r, intervalMs));
    job = await api.job(job.id);
    onProgress?.(job);
  }
  if (job.status === "FAILED") {
    throw new ApiError(409, job.error_code ?? "job_failed", job.error ?? "The job failed without a reason.");
  }
  return job;
}

/** What to show while a job runs: the worker's own words, plus a count when there is a real one. */
export function jobLabel(job: T.Job | undefined): string {
  if (!job) return "Starting…";
  if (job.status === "QUEUED") return "Waiting for a worker…";
  const step = job.step ?? "Working…";
  const counted = job.total ? ` (${job.done ?? 0} of ${job.total})` : "";
  return step.charAt(0).toUpperCase() + step.slice(1) + counted;
}
