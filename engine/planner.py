"""Simple greedy fix planner under an hours budget.

Ranks fixes by (risk_reduction / hours) so the user gets the highest-impact fixes first
within their available time budget (e.g. 4 hours).
"""
from __future__ import annotations

import heapq
import math
from dataclasses import dataclass

from .graph import Edge, Graph


@dataclass(frozen=True)
class Fix:
    """Immutable remediation action with an engineering time cost in hours."""
    id: str
    title: str
    hours: float


@dataclass
class Plan:
    """Ordered remediation plan returned to the UI Fix Cards."""
    steps: list[Fix]
    baseline_risk: float
    residual_risk: float
    hours_used: float
    nodes_visited: int = 0
    algorithm: str = "greedy_ratio"


def edge_weight(e: Edge) -> float:
    """Convert edge likelihood (0..1] to additive Dijkstra weight: -ln(likelihood) >= 0."""
    return -math.log(max(e.likelihood, 1e-6))


def attack_risk(graph: Graph, applied: frozenset[str] = frozenset()) -> float:
    """Maximum attacker expected impact across all crown-jewel targets: impact * exp(-dist)."""
    start = graph.start()
    dist: dict[str, float] = {start: 0.0}
    pq: list[tuple[float, str]] = [(0.0, start)]
    while pq:
        d, u = heapq.heappop(pq)
        if d > dist.get(u, math.inf):
            continue
        for e in graph.out_edges(u):
            if any(fid in applied for fid in e.fix_ids):
                continue
            nd = d + edge_weight(e)
            if nd < dist.get(e.dst, math.inf):
                dist[e.dst] = nd
                heapq.heappush(pq, (nd, e.dst))

    best = 0.0
    for nid, node in graph.nodes.items():
        if node.crown_jewel and nid in dist:
            impact = node.impact
            best = max(best, impact * math.exp(-dist[nid]))
    return best


def plan_fixes(graph: Graph, fixes: list[Fix], budget_hours: float = 4.0) -> Plan:
    """Greedily pick the fix with the best (risk_reduction / hours) within `budget_hours`."""
    applied: frozenset[str] = frozenset()
    left = budget_hours
    base = attack_risk(graph, applied)
    cur = base
    steps: list[Fix] = []
    while True:
        best: tuple[float, Fix] | None = None
        for f in fixes:
            if f.id in applied or f.hours > left + 1e-9:
                continue
            gain = cur - attack_risk(graph, applied | {f.id})
            if gain <= 1e-12:
                continue
            ratio = gain / max(f.hours, 1e-9)
            if best is None or ratio > best[0] + 1e-12:
                best = (ratio, f)
        if best is None:
            break
        f = best[1]
        steps.append(f)
        applied = applied | {f.id}
        left -= f.hours
        cur = attack_risk(graph, applied)
    return Plan(steps, base, cur, sum(f.hours for f in steps), len(steps), "greedy_ratio")
