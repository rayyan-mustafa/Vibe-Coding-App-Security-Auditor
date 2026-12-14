export type VerdictType = "BLOCK" | "WARN" | "PASS";
export type ToolType = "cursor" | "lovable" | "antigravity" | "claude_code";

export interface Target {
  id: string;
  base_url: string;
  repo_url: string | null;
  verify_token: string;
  verified: boolean;
  verified_at: string | null;
  created_at: string;
  verification: {
    dns_txt: { name: string; value: string };
    well_known: string;
  };
}

export interface Audit {
  id: string;
  target_id: string;
  status: string;
  options: Record<string, unknown>;
  readiness_score: number | null;
  verdict: VerdictType | null;
  started_at: string | null;
  finished_at: string | null;
  counts: { findings: number; open: number; fixed: number };
  errors: unknown[];
}

export interface FixCard {
  rank?: number;
  fix_key: string;
  fix_id: string;
  title: string;
  asset: string;
  issue: string;
  hours: number;
  minutes: string;
  severity: "low" | "medium" | "high" | "critical";
  severity_pred: string;
  finding_ids: string[];
  rule_ids: string[];
  has_pr: boolean;
  state: "Open" | "Verified fixed";
}

export interface RescanDelta {
  resolved: string[];
  still_open: string[];
  new: string[];
  cheapest_path_before: string[];
  cheapest_path_after: string[];
  verified: boolean;
}

export interface VerifiedFixItem {
  fix_key: string;
  state: "Verified fixed";
  delta: RescanDelta | null;
}

export interface PlanCompareEntry {
  algorithm: string;
  steps: string[];
  baseline_risk: number;
  residual_risk: number;
  hours_used: number;
  nodes_visited: number;
}

export interface PlanResponse {
  budget_hours: number;
  algorithm: string;
  steps: string[];
  baseline_risk: number;
  residual_risk: number;
  hours_used: number;
  nodes_visited: number;
  cards: FixCard[];
  later: FixCard[];
  verified: VerifiedFixItem[];
  comparison?: {
    greedy: PlanCompareEntry;
    ga: PlanCompareEntry;
  };
}

export interface GraphNodeData {
  id: string;
  type: string;
  props: Record<string, unknown>;
  crown_jewel: boolean;
  hops_to_crown: number | null;
}

export interface GraphEdgeData {
  id: string;
  src: string;
  dst: string;
  kind: string;
  effort: number;
  likelihood: number;
  evidence: string[];
  fix_ids: string[];
  patched: boolean;
}

export interface GraphResponse {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  crown_jewels: string[];
}

export interface PathResult {
  algo: string;
  found: boolean;
  nodes: string[];
  cost: number | null;
  expanded: number;
  expansion_order: string[];
  edges: { id: string; kind: string; effort: number; likelihood: number }[];
  risk: number;
  sentence: string;
}

export interface ProofNode {
  fact?: string;
  rule_id?: string | null;
  finding_ids?: string[];
  children?: ProofNode[];
  [key: string]: unknown;
}

export interface VerdictResponse {
  verdict: VerdictType;
  readiness_score: number;
  blockers: unknown[][];
  warnings: unknown[][];
  proofs: ProofNode[];
}

export interface ClustersResponse {
  k: number;
  elbow_k: number;
  best_k: number;
  inertia: Record<string, number>;
  silhouette: Record<string, number>;
  clusters: { cluster: number; finding_ids: string[]; hours: number }[];
}

export interface MlModelCard {
  name: string;
  version: string;
  metrics: Record<string, unknown> | null;
  data: Record<string, unknown> | null;
  n_features: number | null;
  rules: string[] | null;
}
