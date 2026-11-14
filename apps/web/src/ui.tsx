// Small reusable building blocks. No component library: the app has few, specific needs.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "./api";

export function useApi<R>(load: () => Promise<R>, deps: unknown[] = []) {
  const [state, setState] = useState<{ data?: R; error?: ApiError; loading: boolean }>({ loading: true });
  const run = useCallback(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    load().then(
      (data) => live && setState({ data, loading: false }),
      (e) => live && setState({ error: e instanceof ApiError ? e : new ApiError(0, "error", String(e)), loading: false }),
    );
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(run, [run]);
  return { ...state, reload: run };
}

const TONE: Record<string, string> = {
  CRITICAL: "var(--critical)", HIGH: "var(--high)", MEDIUM: "var(--medium)", UNKNOWN: "var(--unknown)", LOW: "var(--low)",
  INFORMATIONAL: "var(--info)", PASSED: "var(--pq)", VERIFIED: "var(--pq)", SATISFIED: "var(--pq)", COMPLETED: "var(--pq)",
  PREPARED: "var(--action)", READY_FOR_REVIEW: "var(--action)", FAILED: "var(--critical)", VERIFICATION_FAILED: "var(--critical)",
  NOT_SATISFIED: "var(--critical)", BLOCKED: "var(--high)", PARTIAL: "var(--medium)", NEEDS_CONTEXT: "var(--unknown)",
  NOT_RUN: "var(--info)", NO_CHANGES: "var(--info)", POST_QUANTUM: "var(--pq)", HYBRID_POST_QUANTUM: "var(--pq)",
  QUANTUM_VULNERABLE: "var(--high)", CONFIRMED: "var(--pq)", INFERRED: "var(--unknown)",
};
const ACRONYMS: Record<string, string> = { tls: "TLS", ssh: "SSH", jwt: "JWT", rsa: "RSA", ecdsa: "ECDSA", ecdh: "ECDH", pq: "PQ", api: "API", cbom: "CBOM", x509: "X.509" };
/** RISK_LEVEL -> "Risk level", TLS_CONFIGURATION -> "TLS configuration". */
export const pretty = (v: string) =>
  v.toLowerCase().split("_").map((w, i) => ACRONYMS[w] ?? (i === 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w)).join(" ");
const words = pretty;

/** Status or severity label. Colour is paired with the word, never used alone. */
export function Tag({ value }: { value: string }) {
  const c = TONE[value] ?? "var(--info)";
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-xs font-medium"
      style={{ borderColor: c, color: c }}>
      <span aria-hidden className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {words(value)}
    </span>
  );
}

export function Page({ title, lead, actions, children }: { title: string; lead?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto max-w-6xl px-5 py-8 sm:px-8">
      <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {lead && <p className="mt-1 max-w-[70ch] text-muted">{lead}</p>}
        </div>
        {actions}
      </header>
      {children}
    </div>
  );
}

export function Panel({ title, children, aside }: { title?: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="mb-6 rounded-md border border-line bg-panel">
      {title && (
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
          <h2 className="text-sm font-semibold">{title}</h2>
          {aside}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Button({ children, onClick, kind = "primary", disabled, type = "button", title }: {
  children: ReactNode; onClick?: () => void; kind?: "primary" | "quiet"; disabled?: boolean; type?: "button" | "submit"; title?: string;
}) {
  const look = kind === "primary" ? "bg-action text-action-ink border-action" : "bg-transparent text-text border-line hover:border-muted";
  return (
    <button type={type} onClick={onClick} disabled={disabled} title={title}
      className={`rounded-sm border px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${look}`}>
      {children}
    </button>
  );
}

export function Loading({ what = "Loading" }: { what?: string }) {
  return <p role="status" className="py-6 text-muted">{what}…</p>;
}

export function ErrorNote({ error, retry, signInHint = true }: { error: ApiError; retry?: () => void; signInHint?: boolean }) {
  return (
    <div role="alert" className="mb-4 rounded-md border px-4 py-3" style={{ borderColor: "var(--critical)" }}>
      <p className="font-medium">{error.message}</p>
      {error.status === 401 && signInHint && <p className="mt-1 text-sm text-muted">Sign in again, or enter the API token under Settings.</p>}
      {retry && <div className="mt-2"><Button kind="quiet" onClick={retry}>Try again</Button></div>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-line px-5 py-8 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mx-auto mt-1 max-w-[60ch] text-sm text-muted">{children}</div>}
    </div>
  );
}

/** Loading, error and data states in one place so no page forgets one. */
export function Load<R>({ state, children, what }: {
  state: { data?: R; error?: ApiError; loading: boolean; reload: () => void }; children: (data: R) => ReactNode; what?: string;
}) {
  if (state.error) return <ErrorNote error={state.error} retry={state.reload} />;
  if (state.data === undefined) return <Loading what={what} />;
  return <>{children(state.data)}</>;
}

export function Code({ children }: { children: ReactNode }) {
  return <code className="rounded-sm bg-raised px-1 py-0.5 font-mono text-[0.86em]">{children}</code>;
}

export function Diff({ text }: { text: string }) {
  return (
    <pre className="overflow-x-auto rounded-md border border-line bg-ink py-2 font-mono text-[13px] leading-relaxed" aria-label="Proposed diff">
      {text.replace(/\n$/, "").split("\n").map((line, i) => {
        const added = line.startsWith("+") && !line.startsWith("+++");
        const removed = line.startsWith("-") && !line.startsWith("---");
        const meta = /^(diff |--- |\+\+\+ |@@|new file|deleted file)/.test(line);
        return (
          <div key={i} className="px-3" style={{ background: added ? "var(--add)" : removed ? "var(--del)" : undefined, color: meta ? "var(--muted)" : undefined }}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}

export function Confirm({ title, body, action, onConfirm, onCancel }: {
  title: string; body: ReactNode; action: string; onConfirm: () => void; onCancel: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d || d.open) return;
    // showModal gives focus trapping and Escape-to-cancel; fall back where it is unavailable.
    if (typeof d.showModal === "function") d.showModal();
    else d.setAttribute("open", "");
  }, []);
  return (
    <dialog ref={ref} onCancel={onCancel} aria-labelledby="confirm-title"
      className="fixed inset-0 m-auto max-w-lg rounded-md border border-line bg-panel p-5 text-text backdrop:bg-black/60">
      <h2 id="confirm-title" className="text-lg font-semibold">{title}</h2>
      <div className="mt-2 text-sm text-muted">{body}</div>
      <div className="mt-5 flex justify-end gap-2">
        <Button kind="quiet" onClick={onCancel}>Cancel</Button>
        <Button onClick={onConfirm}>{action}</Button>
      </div>
    </dialog>
  );
}

export const when = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString() : "not finished");
export const Th = ({ children }: { children: ReactNode }) => (
  <th scope="col" className="border-b border-line px-3 py-2 text-left text-xs font-medium text-muted">{children}</th>
);
export const Td = ({ children, mono }: { children: ReactNode; mono?: boolean }) => (
  <td className={`border-b border-line px-3 py-2 align-top ${mono ? "font-mono text-[13px]" : ""}`}>{children}</td>
);
