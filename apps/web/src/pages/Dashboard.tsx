import { Link } from "react-router-dom";
import { api } from "../api";
import { Empty, Load, Page, Panel, Tag, Td, Th, useApi, when } from "../ui";

const ORDER = ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN", "LOW", "INFORMATIONAL"];

function Figure({ label, value, to }: { label: string; value: number; to: string }) {
  return (
    <Link to={to} className="block border-l-2 border-line py-1 pl-4 text-text no-underline hover:border-action">
      <span className="block text-3xl font-semibold tabular-nums">{value}</span>
      <span className="text-sm text-muted">{label}</span>
    </Link>
  );
}

export default function DashboardPage() {
  const state = useApi(api.dashboard);
  return (
    <Page title="Dashboard" lead="Every number is counted from stored scans and verification runs. Findings are those of each repository's latest scan.">
      <Load state={state}>
        {(d) => d.repositories === 0 ? (
          <Empty title="No repository is registered yet.">
            <Link to="/repositories">Register a repository</Link> to run the first scan.
          </Empty>
        ) : (
          <>
            <div className="mb-8 grid grid-cols-2 gap-x-6 gap-y-5 md:grid-cols-4">
              <Figure label="Registered repositories" value={d.repositories} to="/repositories" />
              <Figure label="Findings in latest scans" value={d.findings_total} to="/findings" />
              <Figure label="Findings requiring review" value={d.findings_requiring_review} to="/findings" />
              <Figure label="Previews awaiting a decision" value={d.active_migration_plans} to="/migrations" />
              <Figure label="Successful verifications" value={d.successful_verifications} to="/verifications" />
              <Figure label="Blocked or failed verifications" value={d.blocked_migrations} to="/verifications" />
              <Figure label="Scans run" value={d.scans} to="/repositories" />
            </div>
            <Panel title="Findings by risk level">
              {d.findings_total === 0 ? <p className="text-muted">The latest scans found no supported cryptographic patterns.</p> : (
                <ul className="flex flex-wrap gap-x-8 gap-y-2">
                  {ORDER.filter((r) => d.findings_by_risk[r]).map((r) => (
                    <li key={r} className="flex items-center gap-2"><Tag value={r} /><span className="tabular-nums">{d.findings_by_risk[r]}</span></li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="Recent scans">
              {d.recent_scans.length === 0 ? <p className="text-muted">No scan has been run. Start one from a repository page.</p> : (
                <div className="overflow-x-auto">
                  <table>
                    <thead><tr><Th>Repository</Th><Th>Started</Th><Th>Status</Th><Th>Findings</Th></tr></thead>
                    <tbody>
                      {d.recent_scans.map((s) => (
                        <tr key={s.id}>
                          <Td><Link to={`/repositories/${s.repository_id}`}>{s.repository_name}</Link></Td>
                          <Td>{when(s.started_at)}</Td>
                          <Td><Tag value={s.status} /></Td>
                          <Td>{s.findings_total}</Td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </>
        )}
      </Load>
    </Page>
  );
}
