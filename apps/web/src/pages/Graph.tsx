import { useMemo } from "react";
import { api } from "../api";
import type { Graph } from "../types";
import { Empty, Load, Page, Panel, Td, Th, useApi } from "../ui";
import { WithRepository } from "./pick";

const COLUMNS = ["repository", "source_file", "operation", "algorithm", "library"];
const TITLES: Record<string, string> = { repository: "Repository", source_file: "Source files", operation: "Operations", algorithm: "Algorithms", library: "Libraries" };
const W = 1080, COL = W / COLUMNS.length, BOX = 178, ROW = 46;

export function GraphView({ graph }: { graph: Graph }) {
  const layout = useMemo(() => {
    const pos = new Map<string, { x: number; y: number }>();
    let rows = 1;
    COLUMNS.forEach((type, c) => {
      const nodes = graph.nodes.filter((n) => n.type === type);
      rows = Math.max(rows, nodes.length);
      nodes.forEach((n, i) => pos.set(n.id, { x: c * COL + (COL - BOX) / 2, y: 44 + i * ROW }));
    });
    return { pos, height: 60 + rows * ROW };
  }, [graph]);
  const edges = graph.edges.filter((e) => layout.pos.has(e.source) && layout.pos.has(e.target));
  const labels = new Map(graph.nodes.map((n) => [n.id, n.label]));
  const short = (s: string) => (s.length > 27 ? `${s.slice(0, 26)}…` : s);

  return (
    <>
      <div className="overflow-x-auto rounded-md border border-line bg-panel">
        <svg viewBox={`0 0 ${W} ${layout.height}`} className="h-auto w-full min-w-[820px]" role="img"
          aria-label={`Usage graph with ${graph.nodes.length} nodes and ${edges.length} relationships. The same data is in the table below.`}>
          {COLUMNS.map((t, c) => <text key={t} x={c * COL + COL / 2} y={22} textAnchor="middle" fontSize="12" fill="var(--muted)">{TITLES[t]}</text>)}
          {edges.map((e, i) => {
            const a = layout.pos.get(e.source)!, b = layout.pos.get(e.target)!;
            const forward = b.x >= a.x;
            const x1 = forward ? a.x + BOX : a.x, x2 = forward ? b.x : b.x + BOX, y1 = a.y + 15, y2 = b.y + 15, mid = (x1 + x2) / 2;
            const inferred = e.certainty === "INFERRED";
            return <path key={i} d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`} fill="none"
              stroke={inferred ? "var(--unknown)" : "var(--muted)"} strokeWidth={1.2} strokeDasharray={inferred ? "5 4" : undefined} opacity={0.75} />;
          })}
          {graph.nodes.filter((n) => layout.pos.has(n.id)).map((n) => {
            const p = layout.pos.get(n.id)!;
            return (
              <g key={n.id}>
                <title>{n.label}</title>
                <rect x={p.x} y={p.y} width={BOX} height={30} rx={3} fill="var(--raised)" stroke="var(--line)" />
                <text x={p.x + 8} y={p.y + 19} fontSize="11.5" fill="var(--text)" fontFamily="var(--font-mono)">{short(n.label)}</text>
              </g>
            );
          })}
        </svg>
      </div>
      <p className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-sm text-muted">
        <span><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" stroke="var(--muted)" strokeWidth="1.5" /></svg> Confirmed from parsed source</span>
        <span><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" stroke="var(--unknown)" strokeWidth="1.5" strokeDasharray="5 4" /></svg> Inferred by a heuristic, may be wrong</span>
      </p>
      <ul className="mb-6 mt-2 list-disc pl-5 text-sm text-muted">{graph.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      <Panel title="Relationships as a table">
        <div className="overflow-x-auto">
          <table>
            <thead><tr><Th>From</Th><Th>Relationship</Th><Th>To</Th><Th>Certainty</Th><Th>Evidence</Th></tr></thead>
            <tbody>
              {graph.edges.map((e, i) => (
                <tr key={i}><Td mono>{labels.get(e.source) ?? e.source}</Td><Td>{e.type.toLowerCase().replace(/_/g, " ")}</Td><Td mono>{labels.get(e.target) ?? e.target}</Td><Td>{e.certainty.toLowerCase()}</Td><Td>{e.evidence}</Td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

function Loaded({ scanId }: { scanId: string }) {
  const state = useApi(() => api.graph(scanId), [scanId]);
  return <Load state={state}>{(g) => g.edges.length === 0 ? <Empty title="The latest scan found nothing to draw." /> : <GraphView graph={g} />}</Load>;
}

export default function GraphPage() {
  return (
    <Page title="Crypto usage graph" lead="Which files use which algorithms through which libraries, from the latest scan. Remote peers are not shown because static analysis cannot determine them.">
      <WithRepository>{(_repo, scanId) => <Loaded scanId={scanId} />}</WithRepository>
    </Page>
  );
}
