"""Attack graph model (spec section 4). Pure Python, zero web imports."""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str
    effort: int = 1
    likelihood: float = 1.0
    evidence: tuple[str, ...] = ()
    fix_ids: tuple[str, ...] = ()
    patched: bool = False

    @property
    def id(self) -> str:
        return f"{self.src}->{self.dst}:{self.kind}"


@dataclass
class Node:
    id: str
    type: str
    props: dict = field(default_factory=dict)

    @property
    def crown_jewel(self) -> bool:
        return bool(self.props.get("crown_jewel", False))

    @property
    def impact(self) -> float:
        return float(self.props.get("sensitivity", 1.0))


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self._out: dict[str, list[Edge]] = {}

    def add_node(self, id: str, type: str, **props) -> Node:
        node = Node(id, type, dict(props))
        self.nodes[id] = node
        self._out.setdefault(id, [])
        return node

    def add_edge(self, src: str, dst: str, kind: str, effort: int = 1,
                 likelihood: float = 1.0, evidence: tuple[str, ...] = (),
                 fix_ids: tuple[str, ...] = (), patched: bool = False) -> Edge:
        if src not in self.nodes or dst not in self.nodes:
            raise KeyError(f"unknown node in edge {src}->{dst}")
        if not 1 <= effort <= 10:
            raise ValueError("effort must be in 1..10")
        if not 0.0 <= likelihood <= 1.0:
            raise ValueError("likelihood must be in 0..1")
        e = Edge(src, dst, kind, effort, likelihood, tuple(evidence), tuple(fix_ids), patched)
        self._out[src].append(e)
        return e

    def edges(self, include_patched: bool = False) -> list[Edge]:
        return [e for es in self._out.values() for e in es if include_patched or not e.patched]

    def out_edges(self, n: str, include_patched: bool = False) -> list[Edge]:
        return [e for e in self._out.get(n, []) if include_patched or not e.patched]

    def start(self) -> str:
        starts = [n.id for n in self.nodes.values() if n.type == "internet"]
        if len(starts) != 1:
            raise ValueError("graph needs exactly one internet node")
        return starts[0]

    def crown_jewels(self) -> list[str]:
        return [n.id for n in self.nodes.values() if n.crown_jewel]

    def with_patched(self, edge_ids) -> Graph:
        """Copy of the graph with the given edge ids marked patched."""
        ids = set(edge_ids)
        g = Graph()
        g.nodes = {k: Node(v.id, v.type, dict(v.props)) for k, v in self.nodes.items()}
        g._out = {k: [replace(e, patched=True) if e.id in ids else e for e in es]
                  for k, es in self._out.items()}
        return g

    def edges_for_fix(self, fix_id: str) -> list[str]:
        return [e.id for e in self.edges(include_patched=True) if fix_id in e.fix_ids]

    def min_effort(self) -> int:
        es = self.edges()
        return min((e.effort for e in es), default=1)

    def hops_to_crown(self) -> dict[str, int]:
        """BFS hop count from each node to nearest crown jewel on the reversed graph."""
        rev: dict[str, list[str]] = {n: [] for n in self.nodes}
        for e in self.edges():
            rev[e.dst].append(e.src)
        dist = {c: 0 for c in self.crown_jewels()}
        q = deque(dist)
        while q:
            n = q.popleft()
            for p in rev[n]:
                if p not in dist:
                    dist[p] = dist[n] + 1
                    q.append(p)
        return dist

    def heuristic(self):
        """h(n) = min_edge_effort * hops(n): admissible and consistent."""
        hops = self.hops_to_crown()
        m = self.min_effort()
        return lambda n: m * hops[n] if n in hops else math.inf
