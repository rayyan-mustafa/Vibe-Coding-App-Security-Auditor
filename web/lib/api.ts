import type {
  Audit,
  ClustersResponse,
  GraphResponse,
  MlModelCard,
  PathResult,
  PlanResponse,
  RescanDelta,
  Target,
  ToolType,
  VerdictResponse,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "http://127.0.0.1:8000";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      msg = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || data);
    } catch {
      // ignore parse errors
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => req<{ status: string; mode: string; probes_enabled: boolean }>("/health"),
  listTargets: () => req<Target[]>("/targets"),
  createTarget: (base_url: string, repo_url: string | null) =>
    req<Target>("/targets", {
      method: "POST",
      body: JSON.stringify({ base_url, repo_url: repo_url || null }),
    }),
  verifyTarget: (id: string) => req<Target>(`/targets/${id}/verify`, { method: "POST" }),
  createAudit: (target_id: string) =>
    req<Audit>("/audits", { method: "POST", body: JSON.stringify({ target_id }) }),
  getAudit: (id: string) => req<Audit>(`/audits/${id}`),
  getPlan: (id: string, hours = 4, compare = false) =>
    req<PlanResponse>(`/audits/${id}/plan?hours=${hours}&compare=${compare}`),
  getVerdict: (id: string) => req<VerdictResponse>(`/audits/${id}/verdict`),
  getGraph: (id: string) => req<GraphResponse>(`/audits/${id}/graph`),
  getAllPaths: (id: string) => req<{ algos: Record<string, PathResult> }>(`/audits/${id}/paths?algo=all`),
  getDfsPaths: (id: string) =>
    req<{ algo: string; count: number; paths: { nodes: string[]; risk: number; sentence: string }[] }>(
      `/audits/${id}/paths?algo=dfs`
    ),
  getClusters: (id: string) => req<ClustersResponse>(`/audits/${id}/clusters`),
  createFix: (id: string, fix_key: string, tool: ToolType, open_pr = false) =>
    req<{ fix_key: string; tool: ToolType; prompt: string; has_pr: boolean; pr_url: string | null; status: string }>(
      `/audits/${id}/fixes`,
      { method: "POST", body: JSON.stringify({ fix_key, tool, open_pr }) }
    ),
  rescan: (id: string, fix_key: string, simulate_fix = false) =>
    req<{ fix_key: string; state: "Verified fixed" | "Open"; readiness_score: number; verdict: string; delta: RescanDelta }>(
      `/audits/${id}/rescan`,
      { method: "POST", body: JSON.stringify({ fix_key, simulate_fix }) }
    ),
  getMlModels: () => req<MlModelCard[]>("/ml/models"),
};
