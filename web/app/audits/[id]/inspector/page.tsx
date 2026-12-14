"use client";

import "@xyflow/react/dist/style.css";

import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge as FlowEdge,
  type Node as FlowNode,
} from "@xyflow/react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "@/lib/api";
import type {
  ClustersResponse,
  GraphResponse,
  MlModelCard,
  PathResult,
  PlanResponse,
  ProofNode,
  VerdictResponse,
} from "@/lib/types";

type SearchAlgo = "astar" | "bfs" | "greedy" | "dijkstra";

const NODE_COLORS: Record<string, { bg: string; border: string }> = {
  internet: { bg: "#fee2e2", border: "#dc2626" },
  route: { bg: "#e0f2fe", border: "#0284c7" },
  bundle: { bg: "#fef3c7", border: "#d97706" },
  secret: { bg: "#fce7f3", border: "#db2777" },
  role: { bg: "#ede9fe", border: "#7c3aed" },
  db_table: { bg: "#dcfce7", border: "#16a34a" },
  llm_endpoint: { bg: "#ffedd5", border: "#ea580c" },
};

// The API sends Proof.to_dict(): {goal: [...], rule, finding_id, children}. Accept both shapes.
function proofFact(node: ProofNode): string {
  if (typeof node.fact === "string") return node.fact;
  const goal = node.goal;
  if (Array.isArray(goal) && goal.length > 0) {
    return goal.length > 1 ? `${goal[0]}(${goal.slice(1).join(", ")})` : `${goal[0]}`;
  }
  return "?";
}

function ProofTreeBranch({ node, depth = 0 }: { node: ProofNode; depth?: number }) {
  const children = node.children || [];
  const ruleId = node.rule_id ?? (typeof node.rule === "string" ? node.rule : null);
  const findingIds =
    node.finding_ids ?? (typeof node.finding_id === "string" ? [node.finding_id] : []);
  return (
    <div className={depth > 0 ? "ml-4 pl-3 border-l border-slate-200 mt-1.5" : "mt-2"}>
      <details open={depth < 2} className="text-xs">
        <summary className="cursor-pointer font-mono text-slate-800 hover:text-slate-950">
          <span className="font-semibold">{proofFact(node)}</span>
          {ruleId && (
            <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">
              {ruleId}
            </span>
          )}
          {findingIds.length > 0 && (
            <span className="ml-2 text-indigo-700">
              [{findingIds.join(", ")}]
            </span>
          )}
        </summary>
        {children.map((ch, idx) => (
          <ProofTreeBranch key={`${proofFact(ch)}-${idx}`} node={ch} depth={depth + 1} />
        ))}
      </details>
    </div>
  );
}

export default function InspectorPage() {
  const params = useParams<{ id: string }>();
  const auditId = params.id;

  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [algos, setAlgos] = useState<Record<string, PathResult>>({});
  const [dfsInfo, setDfsInfo] = useState<{ count: number; paths: { nodes: string[]; risk: number; sentence: string }[] } | null>(null);
  const [verdict, setVerdict] = useState<VerdictResponse | null>(null);
  const [plan, setPlan] = useState<PlanResponse | null>(null);
  const [clusters, setClusters] = useState<ClustersResponse | null>(null);
  const [models, setModels] = useState<MlModelCard[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeAlgo, setActiveAlgo] = useState<SearchAlgo>("astar");
  const [stepIndex, setStepIndex] = useState<number>(0);
  const [playing, setPlaying] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [g, pAll, pDfs, v, pl, cl, ml] = await Promise.all([
          api.getGraph(auditId),
          api.getAllPaths(auditId),
          api.getDfsPaths(auditId),
          api.getVerdict(auditId),
          api.getPlan(auditId, 4, true),
          api.getClusters(auditId),
          api.getMlModels(),
        ]);
        if (cancelled) return;
        setGraph(g);
        setAlgos(pAll.algos);
        setDfsInfo(pDfs);
        setVerdict(v);
        setPlan(pl);
        setClusters(cl);
        setModels(ml);
        const initialOrder = pAll.algos.astar?.expansion_order || [];
        setStepIndex(initialOrder.length);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load inspector data");
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [auditId]);

  const currentPath = algos[activeAlgo];
  const expansionOrder = currentPath?.expansion_order || [];

  useEffect(() => {
    if (!playing) return;
    if (stepIndex >= expansionOrder.length) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => setStepIndex((s) => s + 1), 450);
    return () => clearTimeout(timer);
  }, [playing, stepIndex, expansionOrder.length]);

  const { flowNodes, flowEdges } = useMemo(() => {
    if (!graph) return { flowNodes: [] as FlowNode[], flowEdges: [] as FlowEdge[] };

    // Group nodes into columns by hops_to_crown (reversed) so internet is left and crown_jewels right
    const maxHops = Math.max(
      1,
      ...graph.nodes.map((n) => (n.hops_to_crown !== null ? n.hops_to_crown : 0))
    );
    const cols: Record<number, typeof graph.nodes> = {};
    for (const n of graph.nodes) {
      const col =
        n.id === "internet"
          ? 0
          : n.crown_jewel
            ? maxHops + 1
            : n.hops_to_crown !== null
              ? maxHops + 1 - n.hops_to_crown
              : maxHops;
      cols[col] = cols[col] || [];
      cols[col].push(n);
    }

    const visitedSet = new Set(expansionOrder.slice(0, stepIndex));
    const pathNodes = new Set(currentPath?.nodes || []);
    const pathEdgeIds = new Set((currentPath?.edges || []).map((e) => e.id));

    const nodes: FlowNode[] = [];
    for (const [colStr, list] of Object.entries(cols)) {
      const col = Number(colStr);
      list.forEach((n, idx) => {
        const palette = NODE_COLORS[n.type] || { bg: "#f1f5f9", border: "#64748b" };
        const inPath = pathNodes.has(n.id);
        const isVisited = visitedSet.has(n.id);
        nodes.push({
          id: n.id,
          position: { x: col * 240, y: idx * 95 },
          data: {
            label: `${n.id}${n.crown_jewel ? " ★" : ""}`,
          },
          style: {
            background: palette.bg,
            border: inPath
              ? "2.5px solid #dc2626"
              : isVisited
                ? "2px solid #f59e0b"
                : `1.5px solid ${palette.border}`,
            borderRadius: 10,
            padding: "8px 12px",
            fontSize: 11,
            fontWeight: inPath ? 700 : 500,
            boxShadow: inPath ? "0 0 0 3px rgba(220,38,38,0.18)" : undefined,
          },
        });
      });
    }

    const edges: FlowEdge[] = graph.edges.map((e) => {
      const inPath = pathEdgeIds.has(e.id);
      return {
        id: e.id,
        source: e.src,
        target: e.dst,
        label: `${e.kind} (${e.effort})`,
        animated: inPath,
        markerEnd: { type: MarkerType.ArrowClosed, color: inPath ? "#dc2626" : "#94a3b8" },
        style: {
          stroke: inPath ? "#dc2626" : e.patched ? "#10b981" : "#94a3b8",
          strokeWidth: inPath ? 2.5 : 1.2,
          strokeDasharray: e.patched ? "5 5" : undefined,
        },
        labelStyle: { fontSize: 10, fill: inPath ? "#991b1b" : "#475569" },
      };
    });

    return { flowNodes: nodes, flowEdges: edges };
  }, [graph, currentPath, expansionOrder, stepIndex]);

  const searchChartData = useMemo(
    () =>
      (["astar", "bfs", "greedy", "dijkstra"] as SearchAlgo[])
        .filter((k) => algos[k])
        .map((k) => ({
          algo: k.toUpperCase(),
          expanded: algos[k].expanded,
          cost: algos[k].cost ?? 0,
        })),
    [algos]
  );

  const clusterChartData = useMemo(() => {
    if (!clusters) return [];
    return Object.keys(clusters.inertia)
      .sort((a, b) => Number(a) - Number(b))
      .map((k) => ({
        k: `k=${k}`,
        inertia: Number(clusters.inertia[k].toFixed(2)),
        silhouette: Number((clusters.silhouette[k] ?? 0).toFixed(3)),
      }));
  }, [clusters]);

  if (loading) {
    return (
      <main className="max-w-6xl mx-auto px-4 py-12">
        <p className="text-sm text-slate-500">Loading technical inspector...</p>
      </main>
    );
  }

  if (error) {
    return (
      <main className="max-w-6xl mx-auto px-4 py-12 space-y-4">
        <p className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-3">
          {error}
        </p>
        <Link href={`/audits/${auditId}`} className="text-sm text-slate-600 underline">
          Back to fix cards
        </Link>
      </main>
    );
  }

  return (
    <main className="max-w-6xl mx-auto px-4 py-8 space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            Technical &amp; Lab Inspector
          </h1>
          <p className="text-xs text-slate-500">
            Attack-path graph, search expansion, backward-chaining proof tree, adversarial planner,
            K-means sprints, and ML model cards.
          </p>
        </div>
        <Link
          href={`/audits/${auditId}`}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
        >
          &larr; Back to fix cards
        </Link>
      </header>

      {/* 1. React Flow Attack-Path Graph + Expansion Animation */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Attack-Path Graph</h2>
            <p className="text-xs text-slate-500">
              Red edges show the chosen {activeAlgo.toUpperCase()} path; amber borders trace node
              expansion order ({stepIndex}/{expansionOrder.length}).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {(["astar", "bfs", "greedy", "dijkstra"] as SearchAlgo[]).map((a) => (
              <button
                key={a}
                type="button"
                onClick={() => {
                  setPlaying(false);
                  setActiveAlgo(a);
                  setStepIndex(algos[a]?.expansion_order.length ?? 0);
                }}
                className={`px-2.5 py-1 rounded text-xs font-medium ${
                  activeAlgo === a
                    ? "bg-slate-900 text-white"
                    : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                }`}
              >
                {a.toUpperCase()}
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                if (stepIndex >= expansionOrder.length) setStepIndex(0);
                setPlaying((p) => !p);
              }}
              className="px-2.5 py-1 rounded text-xs font-medium bg-indigo-600 text-white hover:bg-indigo-700"
            >
              {playing ? "Pause" : "Play expansion"}
            </button>
            <input
              aria-label="Expansion step"
              type="range"
              min={0}
              max={expansionOrder.length}
              value={stepIndex}
              onChange={(e) => {
                setPlaying(false);
                setStepIndex(Number(e.target.value));
              }}
              className="w-28"
            />
          </div>
        </div>

        <div className="h-[380px] border border-slate-200 rounded-lg bg-slate-50">
          <ReactFlow nodes={flowNodes} edges={flowEdges} fitView>
            <Background />
            <Controls />
          </ReactFlow>
        </div>

        {currentPath && (
          <p className="text-xs text-slate-600">
            <span className="font-semibold">Selected path:</span> {currentPath.sentence} (cost{" "}
            {currentPath.cost ?? "N/A"}, expanded {currentPath.expanded} nodes)
          </p>
        )}
      </section>

      {/* 2. Search Comparison Bar Chart + DFS Paths */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">
            Search Expansion &amp; Cost Comparison
          </h2>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={searchChartData}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="algo" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <Bar dataKey="expanded" name="Nodes expanded" fill="#4f46e5" />
                <Bar dataKey="cost" name="Path cost" fill="#dc2626" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">
            DFS Enumerated Attack Paths ({dfsInfo?.count ?? 0})
          </h2>
          <div className="max-h-60 overflow-y-auto space-y-2">
            {(dfsInfo?.paths || []).slice(0, 12).map((p, idx) => (
              <div key={idx} className="text-xs bg-slate-50 border border-slate-200 rounded-lg p-2.5">
                <div className="font-mono text-slate-800">{p.nodes.join(" -> ")}</div>
                <div className="text-slate-500 mt-0.5">Risk: {p.risk.toFixed(3)}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 3. Backward-Chaining Proof Tree */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-900">
            Expert System Verdict &amp; Proof Tree (R01-R34)
          </h2>
          <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full bg-slate-100 text-slate-800">
            {verdict?.verdict} ({verdict?.readiness_score}/100)
          </span>
        </div>
        {(verdict?.proofs || []).length === 0 ? (
          <p className="text-xs text-slate-500">No blockers or warnings proven.</p>
        ) : (
          <div className="space-y-2">
            {verdict?.proofs.map((proof, idx) => (
              <ProofTreeBranch key={`${proof.fact}-${idx}`} node={proof} />
            ))}
          </div>
        )}
      </section>

      {/* 4. Alpha-Beta vs Greedy & GA Planner Comparison */}
      {plan && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">
            4-Hour Fix Planner: Alpha-Beta vs. Greedy &amp; GA
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-4">Algorithm</th>
                  <th className="py-2 pr-4">Baseline risk</th>
                  <th className="py-2 pr-4">Residual risk</th>
                  <th className="py-2 pr-4">Hours used</th>
                  <th className="py-2 pr-4">Nodes visited</th>
                  <th className="py-2">Selected fixes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {[
                  {
                    algorithm: plan.algorithm,
                    baseline_risk: plan.baseline_risk,
                    residual_risk: plan.residual_risk,
                    hours_used: plan.hours_used,
                    nodes_visited: plan.nodes_visited,
                    steps: plan.steps,
                  },
                  ...(plan.comparison ? [plan.comparison.greedy, plan.comparison.ga] : []),
                ].map((row) => (
                  <tr key={row.algorithm}>
                    <td className="py-2 pr-4 font-semibold text-slate-900">{row.algorithm}</td>
                    <td className="py-2 pr-4">{row.baseline_risk.toFixed(3)}</td>
                    <td className="py-2 pr-4 font-medium text-emerald-700">
                      {row.residual_risk.toFixed(3)}
                    </td>
                    <td className="py-2 pr-4">{row.hours_used}h</td>
                    <td className="py-2 pr-4">{row.nodes_visited}</td>
                    <td className="py-2 font-mono">{row.steps.join(", ") || "none"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 5. K-Means Fix Sprints & Before/After Verification Diff */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">K-Means Fix Sprints</h2>
            <span className="text-xs text-slate-500">
              best_k={clusters?.best_k ?? "-"} · elbow_k={clusters?.elbow_k ?? "-"}
            </span>
          </div>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={clusterChartData}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="k" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="inertia" name="Inertia" fill="#0284c7" />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="space-y-1.5">
            {(clusters?.clusters || []).map((c) => (
              <div key={c.cluster} className="text-xs bg-slate-50 rounded p-2 flex justify-between">
                <span className="font-medium">
                  Sprint {c.cluster + 1} ({c.finding_ids.length} findings)
                </span>
                <span className="text-slate-600">{c.hours}h</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">
            Before / After Verification Diff
          </h2>
          {(plan?.verified || []).length === 0 ? (
            <p className="text-xs text-slate-500">
              No verified fixes yet. Click &ldquo;Retest now&rdquo; on a fix card to record a
              before/after path diff.
            </p>
          ) : (
            <div className="space-y-3">
              {plan?.verified.map((v) => (
                <div key={v.fix_key} className="text-xs bg-emerald-50 border border-emerald-200 rounded-lg p-3 space-y-1">
                  <div className="font-semibold text-emerald-900">{v.fix_key}</div>
                  {v.delta && (
                    <>
                      <div>
                        Before: {v.delta.cheapest_path_before.join(" -> ") || "none"}
                      </div>
                      <div>
                        After: {v.delta.cheapest_path_after.join(" -> ") || "no path"}
                      </div>
                      <div className="text-emerald-800">
                        Resolved: {v.delta.resolved.join(", ") || "none"}
                      </div>
                    </>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* 6. ML Model Cards */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4 shadow-sm">
        <h2 className="text-base font-semibold text-slate-900">
          ML Model Cards (Labs 12-15)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {models.map((m) => (
            <div key={`${m.name}-${m.version}`} className="border border-slate-200 rounded-lg p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sm text-slate-900">{m.name}</span>
                <span className="text-xs bg-slate-100 text-slate-600 px-2 py-0.5 rounded">
                  {m.version}
                </span>
              </div>
              {m.n_features && (
                <p className="text-xs text-slate-500">Features: {m.n_features}</p>
              )}
              {m.metrics && (
                <pre className="text-[11px] bg-slate-50 rounded p-2 overflow-x-auto text-slate-700">
                  {JSON.stringify(m.metrics, null, 2)}
                </pre>
              )}
              {m.rules && m.rules.length > 0 && (
                <details className="text-xs">
                  <summary className="cursor-pointer text-slate-600">
                    IF/THEN rules ({m.rules.length})
                  </summary>
                  <pre className="mt-1 text-[11px] bg-slate-50 rounded p-2 overflow-x-auto max-h-36">
                    {m.rules.join("\n")}
                  </pre>
                </details>
              )}
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
