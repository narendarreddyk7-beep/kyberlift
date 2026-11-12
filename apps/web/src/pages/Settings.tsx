import { useState } from "react";
import { api, getToken, setToken } from "../api";
import { Button, Code, Load, Page, Panel, useApi } from "../ui";

export default function SettingsPage() {
  const state = useApi(api.settings);
  const [token, setLocal] = useState(getToken());
  const [saved, setSaved] = useState("");
  return (
    <Page title="Settings" lead="These are the settings the API is running with. They are changed through environment variables, then a restart; this page does not edit them.">
      <Panel title="API access from this browser">
        <form onSubmit={(e) => { e.preventDefault(); setToken(token.trim()); setSaved(token.trim() ? "Token saved for this tab." : "Token removed."); state.reload(); }}
          className="flex flex-wrap items-end gap-3">
          <label className="grow text-sm"><span className="mb-1 block font-medium">API token</span>
            <input type="password" autoComplete="off" value={token} onChange={(e) => setLocal(e.target.value)} className="w-full rounded-sm border border-line bg-ink px-2.5 py-1.5" /></label>
          <Button type="submit">Save token</Button>
        </form>
        <p className="mt-2 text-sm text-muted">Only needed when the API was started with <Code>KYBERLIFT_API_TOKEN</Code>. It is kept in this tab's session storage and forgotten when the tab closes.</p>
        <p role="status" className="mt-1 min-h-5 text-sm">{saved}</p>
      </Panel>
      <Load state={state}>
        {(s) => (
          <>
            <Panel title="Project">
              <dl className="grid gap-4 text-sm sm:grid-cols-3">
                <div><dt className="font-medium">Version</dt><dd className="text-muted">{s.version}</dd></div>
                <div><dt className="font-medium">Database</dt><dd className="text-muted">{s.database}</dd></div>
                <div><dt className="font-medium">Authentication</dt><dd className="text-muted">{s.authentication}</dd></div>
              </dl>
            </Panel>
            <Panel title="Approved workspaces">
              {s.approved_workspaces.length ? <ul className="space-y-1 text-sm">{s.approved_workspaces.map((w) => <li key={w}><Code>{w}</Code></li>)}</ul>
                : <p className="text-sm text-muted">None. No repository can be registered until <Code>KYBERLIFT_WORKSPACES</Code> is set.</p>}
              <p className="mt-2 text-sm text-muted">Repositories can only be registered inside these directories. Set with <Code>KYBERLIFT_WORKSPACES</Code>.</p>
            </Panel>
            <Panel title="Scanner configuration">
              <dl className="grid gap-4 text-sm sm:grid-cols-2">
                <div><dt className="font-medium">Languages</dt><dd className="text-muted">{s.scanner.languages.join(", ")}</dd></div>
                <div><dt className="font-medium">Limits</dt><dd className="text-muted">{s.scanner.max_files.toLocaleString()} files, {(s.scanner.max_file_size_bytes / 1048576).toFixed(0)} MiB per file</dd></div>
                <div className="sm:col-span-2"><dt className="font-medium">Skipped directories</dt><dd className="text-muted">{s.scanner.ignored_directories.join(", ")}</dd></div>
                <div className="sm:col-span-2"><dt className="font-medium">Verification</dt><dd className="text-muted">{s.verification}</dd></div>
              </dl>
            </Panel>
            <div className="grid gap-x-6 md:grid-cols-2">
              <Panel title="GitHub integration"><p className="text-sm text-muted">{s.github_integration.configured ? "Configured." : `Not available. ${s.github_integration.note}`}</p></Panel>
              <Panel title="AI provider"><p className="text-sm text-muted">{s.ai_assistant.configured ? "Configured." : `Not available. ${s.ai_assistant.note}`}</p></Panel>
            </div>
          </>
        )}
      </Load>
    </Page>
  );
}
