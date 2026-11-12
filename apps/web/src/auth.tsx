// Who is signed in, and what they may do. The server enforces every permission; this only
// hides controls that would be refused, so people are not offered actions they cannot take.
import { createContext, useCallback, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, SIGNED_OUT_EVENT, setToken } from "./api";
import type { Me, Role } from "./types";
import { Button, ErrorNote } from "./ui";

const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 };

// "unknown" covers an API that could not be asked (unreachable, or an older server):
// pages then load as usual and show the API's own errors.
const UNKNOWN: Me = { authenticated: true, mode: "unknown", name: "", role: "admin", repositories: {} };

const AuthContext = createContext<{ me: Me; refresh: () => void }>({ me: UNKNOWN, refresh: () => undefined });

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const refresh = useCallback(() => {
    api.me().then(setMe, () => setMe(UNKNOWN));
  }, []);
  useEffect(() => {
    refresh();
    window.addEventListener(SIGNED_OUT_EVENT, refresh);
    return () => window.removeEventListener(SIGNED_OUT_EVENT, refresh);
  }, [refresh]);
  if (me === null) return <p className="p-8 text-sm text-muted" role="status">Checking your session…</p>;
  return <AuthContext.Provider value={{ me, refresh }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);

/** Whether the signed-in person may act with `need` on a repository (or anywhere, without an id). */
export function useCan(need: Role, repositoryId?: string): boolean {
  const { me } = useAuth();
  if (!me.authenticated) return false;
  if (me.role === "admin") return true;
  if (need === "admin") return false;
  if (!repositoryId) return RANK[me.role] >= RANK[need];
  const grant = me.repositories[repositoryId];
  return !!grant && Math.min(RANK[grant], RANK[me.role]) >= RANK[need];
}

/** Shown instead of a control the person's role does not allow. */
export function NotAllowed({ need, action = "This" }: { need: Role; action?: string }) {
  return <p className="text-sm text-muted">{action} needs the {need} role on this repository. Ask an admin for access.</p>;
}

export function SignIn() {
  const { me, refresh } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [token, setLocalToken] = useState("");
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const accounts = me.mode === "accounts";

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      if (accounts) {
        await api.login(username.trim(), password);
      } else {
        setToken(token.trim());
        const now = await api.me();
        if (!now.authenticated) throw new ApiError(401, "invalid_token", "That token was not accepted.");
      }
      setPassword("");
      refresh();
    } catch (err) {
      if (!accounts) setToken("");
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  const field = "w-full rounded-sm border border-line bg-ink px-2.5 py-1.5";
  return (
    <main id="main" className="mx-auto max-w-sm px-6 py-16">
      <h1 className="text-2xl font-semibold tracking-tight">Sign in to Kyberlift</h1>
      <p className="mt-2 text-sm text-muted">
        {accounts ? "Use the account an administrator created for you." : "This server is protected by an API token. It is kept for this tab only."}
      </p>
      <form onSubmit={submit} className="mt-6 space-y-4">
        {accounts ? (
          <>
            <label className="block text-sm"><span className="mb-1 block font-medium">Username</span>
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required className={field} /></label>
            <label className="block text-sm"><span className="mb-1 block font-medium">Password</span>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required className={field} /></label>
          </>
        ) : (
          <label className="block text-sm"><span className="mb-1 block font-medium">API token</span>
            <input type="password" value={token} onChange={(e) => setLocalToken(e.target.value)} autoComplete="off" required className={field} /></label>
        )}
        <Button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Button>
      </form>
      {error && <div className="mt-4"><ErrorNote error={error} signInHint={false} /></div>}
    </main>
  );
}

export function SessionBox() {
  const { me, refresh } = useAuth();
  if (me.mode === "unknown") return null;
  const signOut = async () => {
    setToken("");
    try { await api.logout(); } catch { /* the session is ended locally either way */ }
    refresh();
  };
  return (
    <div className="text-sm text-muted">
      {me.mode === "local" ? <p>Local single-user mode</p> : (
        <>
          <p>Signed in as <span className="text-text">{me.name}</span> ({me.role})</p>
          <button type="button" onClick={signOut} className="mt-1 underline underline-offset-4 hover:text-text">Sign out</button>
        </>
      )}
    </div>
  );
}
