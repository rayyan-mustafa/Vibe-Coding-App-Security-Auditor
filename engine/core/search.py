"""Labs 4-6: BFS, DFS, greedy best-first, A*, Dijkstra. Hand-written, no networkx.

================================================================================
PRESENTATION GUIDE — SLOT 2 (0:30–1:30)
================================================================================
WHAT TO EXPLAIN TO SIR:
  - Why graphs? Flat scanners treat a leaked key and an open DB table separately.
    We connect them into a directed Attack Graph (Internet -> Route -> Secret -> DB).
  - BFS (Lab 4): Explores by hop count; ignores edge effort -> suboptimal cost 8.00.
  - DFS (Lab 4): Explores deep first -> finds long path (5 hops, cost 6.00) + detects cycles.
  - Greedy Best-First (Lab 5): Orders by heuristic h(n) only -> fast (3 expanded), suboptimal (8.00).
  - Dijkstra (Lab 6): Orders by g(n) only (h=0) -> optimal cost 5.00, but 8 expansions.
  - A* Search (Lab 6): Orders by f(n) = g(n) + h(n) -> optimal cost 5.00 in 6 expansions
    (25% fewer node expansions than Dijkstra!).

KEY INDICATOR TO REMEMBER:
  - Admissible heuristic h(n) never overestimates remaining effort to a crown jewel,
    guaranteeing A* finds the exact minimum-effort exploit path.
================================================================================
"""
from __future__ import annotations

import heapq
import itertools
import math
from collections import deque
from dataclasses import dataclass, field

from ..graph import Edge, Graph


@dataclass
class SearchResult:
    """Unified output container returned by BFS, DFS, Greedy, A*, and Dijkstra."""
    found: bool                                             # True if any crown jewel was reached
    path: list[Edge] = field(default_factory=list)          # Ordered edges from start to goal
    cost: float = math.inf                                  # Total effort cost along `path`
    expanded: int = 0                                       # Number of nodes popped/expanded (efficiency metric)
    expansion_order: list[str] = field(default_factory=list)  # Exact sequence of visited node IDs

    @property
    def nodes(self) -> list[str]:
        """Convert edge list into a readable list of node IDs: [src, dst1, dst2, ...]."""
        if not self.path:
            return []
        return [self.path[0].src] + [e.dst for e in self.path]


def _goal_set(graph: Graph, goals) -> set[str]:
    """Return target goal nodes; defaults to all crown jewels (DB tables, LLM endpoints)."""
    return set(goals) if goals is not None else set(graph.crown_jewels())


def _cost(path: list[Edge]) -> float:
    """Sum edge effort weights along a candidate attack path."""
    return float(sum(e.effort for e in path))


def bfs(graph: Graph, start: str | None = None, goals=None) -> SearchResult:
    """Lab 4 — Breadth-First Search: fewest-hop route, ignores edge weights. Goal test on generation."""
    start = start or graph.start()
    goal = _goal_set(graph, goals)
    if start in goal:
        return SearchResult(True, [], 0.0, 0, [])
    parent: dict[str, Edge | None] = {start: None}  # Tracks backpointers for path reconstruction
    q = deque([start])                              # FIFO queue guarantees shortest hop count
    order: list[str] = []
    while q:
        n = q.popleft()
        order.append(n)
        for e in graph.out_edges(n):
            if e.dst in parent:                     # Already discovered -> skip to avoid cycles
                continue
            parent[e.dst] = e
            if e.dst in goal:                       # Early goal test upon generation
                path = _rebuild(parent, e.dst)
                return SearchResult(True, path, _cost(path), len(order), order)
            q.append(e.dst)
    return SearchResult(False, [], math.inf, len(order), order)


def _rebuild(parent: dict[str, Edge | None], node: str) -> list[Edge]:
    """Walk backwards from goal node to start using parent edge pointers, then reverse."""
    path: list[Edge] = []
    while parent[node] is not None:
        e = parent[node]
        assert e is not None
        path.append(e)
        node = e.src
    return path[::-1]


def dfs_first(graph: Graph, start: str | None = None, goals=None) -> SearchResult:
    """Lab 4 — Depth-First Search (iterative stack): finds a path quickly, not guaranteed shortest."""
    start = start or graph.start()
    goal = _goal_set(graph, goals)
    seen = {start}
    order: list[str] = []
    stack: list[tuple[str, list[Edge]]] = [(start, [])]  # LIFO stack drives depth-first exploration
    while stack:
        n, path = stack.pop()
        order.append(n)
        if n in goal:
            return SearchResult(True, path, _cost(path), len(order), order)
        # Push in reverse so the first outgoing edge is popped first.
        for e in reversed(graph.out_edges(n)):
            if e.dst not in seen:
                seen.add(e.dst)
                stack.append((e.dst, path + [e]))
    return SearchResult(False, [], math.inf, len(order), order)


def path_risk(graph: Graph, path: list[Edge]) -> float:
    """Compute attack path risk: impact(target) * product(edge likelihoods).
    Note: longer paths multiply more probabilities <= 1, reducing compound likelihood.
    """
    if not path:
        return 0.0
    p = graph.nodes[path[-1].dst].impact
    for e in path:
        p *= e.likelihood
    return p


def dfs_all_paths(graph: Graph, start: str | None = None, goals=None,
                  max_depth: int = 8, max_paths: int = 500) -> list[list[Edge]]:
    """Enumerate all simple attack paths up to `max_depth`, sorted by highest risk first."""
    start = start or graph.start()
    goal = _goal_set(graph, goals)
    out: list[list[Edge]] = []  #to gather the simple paths, not repeated ones

    def rec(n: str, path: list[Edge], visited: set[str]) -> None:
        if len(out) >= max_paths:
            return
        if n in goal and path:
            out.append(list(path))
        if len(path) >= max_depth:
            return
        for e in graph.out_edges(n):
            if e.dst in visited:                    # Enforce simple paths (no repeated nodes)
                continue
            #backtracking 
            visited.add(e.dst)
            path.append(e)
            rec(e.dst, path, visited)
            path.pop()                              # Backtrack for next branch
            visited.discard(e.dst)

    rec(start, [], {start})
    out.sort(key=lambda p: -path_risk(graph, p))    # Rank deadliest paths at index 0
    return out


def find_cycles(graph: Graph) -> list[list[str]]:
    """Three-color DFS cycle detection (0=white unvisited, 1=grey active stack, 2=black done).
    Used to flag privilege-escalation / IAM role-assumption loops.
    """
    color = {n: 0 for n in graph.nodes}
    cycles: list[list[str]] = []
    stack: list[str] = []

    def visit(n: str) -> None:
        color[n] = 1                                # Mark grey: currently on recursion stack
        stack.append(n)
        for e in graph.out_edges(n):
            if color[e.dst] == 0:
                visit(e.dst)
            elif color[e.dst] == 1:                 # Back-edge to grey node => cycle found!
                cycles.append(stack[stack.index(e.dst):] + [e.dst])
        stack.pop()
        color[n] = 2                                # Mark black: completely explored

#to cover the disconnected components
    for n in list(graph.nodes):
        if color[n] == 0:
            visit(n)
    return cycles


def _best_first(graph: Graph, start: str, goal: set[str], priority) -> SearchResult:
    """Shared priority-queue engine for Greedy, A*, and Dijkstra (only `priority` differs)."""
    h = graph.heuristic()                           # Admissible lower-bound distance to crown jewel
    tie = itertools.count()                         # Monotonic tie-breaker so heap never compares strings
    g_best = {start: 0.0}                           # Best known path cost g(n) from start
    parent: dict[str, Edge | None] = {start: None}
    heap = [(priority(0.0, start, h), next(tie), 0.0, start)]
    closed: set[str] = set()
    order: list[str] = []
    while heap:
        _, _, g, n = heapq.heappop(heap)
        if n in closed or g > g_best.get(n, math.inf):  # Skip stale duplicate heap entries
            continue
        closed.add(n)
        order.append(n)
        if n in goal:                               # Goal reached at minimum f(n)
            path = _rebuild(parent, n)
            return SearchResult(True, path, _cost(path), len(order), order)
        for e in graph.out_edges(n):
            ng = g + e.effort                       # Tentative path cost through edge e
            if e.dst in closed:
                continue
            if priority is _GREEDY:
                if e.dst in parent:                 # Greedy visits each node once
                    continue
            elif ng >= g_best.get(e.dst, math.inf): # Ignore non-improving paths
                continue
            g_best[e.dst] = ng
            parent[e.dst] = e
            heapq.heappush(heap, (priority(ng, e.dst, h), next(tie), ng, e.dst))
    return SearchResult(False, [], math.inf, len(order), order)


def _GREEDY(g, n, h):
    """Priority f(n) = h(n) — ignores past cost g(n)."""
    return h(n)


def _ASTAR(g, n, h):
    """Priority f(n) = g(n) + h(n) — balances actual cost + admissible estimate."""
    return g + h(n)


def _DIJKSTRA(g, n, h):
    """Priority f(n) = g(n) — uniform-cost search (h = 0)."""
    return g


def greedy(graph: Graph, start: str | None = None, goals=None) -> SearchResult:
    """Lab 5 — Greedy best-first: fast expansion, but not guaranteed optimal."""
    return _best_first(graph, start or graph.start(), _goal_set(graph, goals), _GREEDY)


def astar(graph: Graph, start: str | None = None, goals=None) -> SearchResult:
    """Lab 6 — A* Search: optimal cost with minimal expansions via f = g + h."""
    return _best_first(graph, start or graph.start(), _goal_set(graph, goals), _ASTAR)


def dijkstra(graph: Graph, start: str | None = None, goals=None) -> SearchResult:
    """Lab 6 — Dijkstra's algorithm: optimal cost, explores blindly without heuristic."""
    return _best_first(graph, start or graph.start(), _goal_set(graph, goals), _DIJKSTRA)
