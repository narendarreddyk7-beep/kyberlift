import { useEffect, useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router-dom";
import { AuthProvider, SessionBox, SignIn, useAuth } from "./auth";
import DashboardPage from "./pages/Dashboard";
import FindingDetailPage from "./pages/FindingDetail";
import FindingsPage from "./pages/Findings";
import GraphPage from "./pages/Graph";
import LandingPage from "./pages/Landing";
import { MigrationPage, PlannerPage } from "./pages/Migrations";
import { RepositoriesPage, RepositoryPage } from "./pages/Repositories";
import ReportsPage from "./pages/Reports";
import SettingsPage from "./pages/Settings";
import { VerificationPage, VerificationsPage } from "./pages/Verifications";
import { Empty, Page } from "./ui";

const NAV: [string, string][] = [
  ["/dashboard", "Dashboard"], ["/repositories", "Repositories"], ["/findings", "Findings"], ["/graph", "Usage graph"],
  ["/migrations", "Migration planner"], ["/verifications", "Verification"], ["/reports", "Reports and CBOM"], ["/settings", "Settings"],
];

export default function App() {
  return <AuthProvider><Shell /></AuthProvider>;
}

function Shell() {
  const { me } = useAuth();
  const { pathname } = useLocation();
  const [light, setLight] = useState(() => {
    try { return localStorage.getItem("kyberlift.theme") === "light"; } catch { return false; }
  });
  useEffect(() => {
    document.documentElement.classList.toggle("light", light);
    try { localStorage.setItem("kyberlift.theme", light ? "light" : "dark"); } catch { /* ignore */ }
  }, [light]);

  if (!me.authenticated && pathname !== "/") return <SignIn />;

  return (
    <div className="min-h-screen md:flex">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:bg-panel focus:p-2">Skip to content</a>
      <nav aria-label="Main" className="border-b border-line bg-panel md:sticky md:top-0 md:h-screen md:w-56 md:shrink-0 md:border-b-0 md:border-r">
        <NavLink to="/" className="block px-5 pb-3 pt-5 text-lg font-semibold tracking-tight text-text no-underline">
          Kyberlift
          <span className="block text-xs font-normal text-muted">Pre-release. Not certified.</span>
        </NavLink>
        <ul className="flex gap-1 overflow-x-auto px-3 pb-3 md:block md:space-y-0.5">
          {NAV.map(([to, label]) => (
            <li key={to}>
              <NavLink to={to} className={({ isActive }) =>
                `block whitespace-nowrap rounded-sm px-2.5 py-1.5 text-sm no-underline ${isActive ? "bg-raised font-medium text-text" : "text-muted hover:text-text"}`}>
                {label}
              </NavLink>
            </li>
          ))}
        </ul>
        <div className="space-y-3 px-5 pb-5 md:absolute md:bottom-0">
          <SessionBox />
          <button type="button" onClick={() => setLight(!light)} className="text-sm text-muted underline underline-offset-4 hover:text-text">
            Use {light ? "dark" : "light"} theme
          </button>
        </div>
      </nav>
      <main id="main" className="min-w-0 flex-1">
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/repositories" element={<RepositoriesPage />} />
          <Route path="/repositories/:id" element={<RepositoryPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/scans/:scanId/findings/:findingId" element={<FindingDetailPage />} />
          <Route path="/graph" element={<GraphPage />} />
          <Route path="/migrations" element={<PlannerPage />} />
          <Route path="/migrations/:id" element={<MigrationPage />} />
          <Route path="/verifications" element={<VerificationsPage />} />
          <Route path="/verifications/:id" element={<VerificationPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Page title="Page not found"><Empty title="There is nothing at this address.">Use the menu to continue.</Empty></Page>} />
        </Routes>
      </main>
    </div>
  );
}
