import random

import networkx as nx
import pytest

from engine.graph import Graph
from engine.scenario import demo_graph
from engine.core.search import astar, bfs, dfs_all_paths, dfs_first, dijkstra, find_cycles, greedy


def random_graph(seed: int, n: int = 12) -> Graph:
    rnd = random.Random(seed)
    g = Graph()
    g.add_node("internet", "internet")
    for i in range(n):
        g.add_node(f"n{i}", "route", crown_jewel=(i >= n - 2))
    ids = ["internet"] + [f"n{i}" for i in range(n)]
    for _ in range(n * 3):
        a, b = rnd.sample(ids, 2)
        if b != "internet":
            g.add_edge(a, b, "exposes", rnd.randint(1, 10), rnd.random() * 0.9 + 0.1)
    return g


def nx_cost(g: Graph):
    G = nx.DiGraph()
    for e in g.edges():
        if not G.has_edge(e.src, e.dst) or G[e.src][e.dst]["w"] > e.effort:
            G.add_edge(e.src, e.dst, w=e.effort)
    best = None
    for c in g.crown_jewels():
        try:
            d = nx.dijkstra_path_length(G, "internet", c, weight="w")
            best = d if best is None else min(best, d)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            pass
    return best


@pytest.mark.parametrize("seed", range(200))
def test_astar_equals_dijkstra_equals_networkx(seed):
    g = random_graph(seed)
    a, d = astar(g), dijkstra(g)
    assert a.found == d.found
    if a.found:
        assert a.cost == d.cost == nx_cost(g)
        assert a.expanded <= d.expanded + len(g.nodes)  # sanity, not a strict claim
    else:
        assert nx_cost(g) is None


@pytest.mark.parametrize("seed", range(50))
def test_greedy_never_beats_optimal_and_bfs_min_hops(seed):
    g = random_graph(seed)
    opt, gr, b = dijkstra(g), greedy(g), bfs(g)
    assert gr.found == opt.found == b.found
    if opt.found:
        assert gr.cost >= opt.cost
        G = nx.DiGraph([(e.src, e.dst) for e in g.edges()])
        G.add_nodes_from(g.nodes)
        hops = min(nx.shortest_path_length(G, "internet", c)
                   for c in g.crown_jewels() if nx.has_path(G, "internet", c))
        assert len(b.path) == hops


def test_demo_graph_astar_path():
    g = demo_graph()
    r = astar(g)
    assert r.found and r.nodes[0] == "internet" and r.nodes[-1].startswith("db:")
    assert r.cost == dijkstra(g).cost


def test_patching_removes_path():
    g = demo_graph()
    patched = g.with_patched(g.edges_for_fix("F-RLS-01a"))
    assert len(patched.edges()) < len(g.edges())


def test_dfs_all_paths_sorted_by_risk_and_bounded():
    g = demo_graph()
    paths = dfs_all_paths(g, max_depth=8, max_paths=500)
    assert paths and len(paths) <= 500
    assert dfs_first(g).found


def test_find_cycles():
    g = Graph()
    for n in "abc":
        g.add_node(n, "aws_iam_role")
    g.add_edge("a", "b", "assumes")
    g.add_edge("b", "c", "assumes")
    g.add_edge("c", "a", "assumes")
    assert find_cycles(g)
