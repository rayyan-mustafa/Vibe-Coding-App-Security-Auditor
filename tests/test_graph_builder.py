import itertools
import random

import pytest

from engine.planner import plan_fixes
from engine.catalog import load_catalog
from engine.core.chaining import RULES, forward_chain, verdict
from engine.graph_builder import (
    FACT_ONLY_RULES,
    GRAPH_RULES,
    HANDLED_RULES,
    NO_EFFECT_RULES,
    build_graph,
    to_fixes,
)
from engine.models import Asset, Evidence, Location, RawFinding, normalize
from engine.scenario import demo_findings
from engine.core.search import astar, bfs, dijkstra

CAT = load_catalog()
SITE = "https://demo.example"


def mk(rule, atype, ref, url=None, file=None, conf=0.9, **details):
    raw = RawFinding(source="t", rule_id=rule, title=f"{rule} {ref}",
                     asset=Asset(type=atype, ref=ref), location=Location(url=url, file=file),
                     evidence=Evidence(details=details, columns=["email"] if atype == "db_table"
                                       else []), confidence=conf)
    return normalize([raw], "a1", CAT.rules)[0]


def build(*fs):
    return build_graph(fs, site=SITE, catalog=CAT)


def test_every_catalog_rule_is_classified():
    assert set(CAT.rules) == HANDLED_RULES
    assert not (GRAPH_RULES & FACT_ONLY_RULES or GRAPH_RULES & NO_EFFECT_RULES
                or FACT_ONLY_RULES & NO_EFFECT_RULES)


def test_demo_findings_graph_verdict_and_path():
    b = build_graph(demo_findings(), site=SITE)
    assert not b.unmapped
    assert verdict(b.facts).verdict == "BLOCK"
    g = b.graph
    a, d = astar(g), dijkstra(g)
    assert a.found and a.cost == d.cost
    assert bfs(g).found
    assert a.nodes[0] == "internet" and g.nodes[a.nodes[-1]].crown_jewel


def test_facts_are_grounded_in_real_finding_ids():
    fs = demo_findings()
    b = build_graph(fs, site=SITE)
    ids = {f.id for f in fs}
    assert b.facts and set(b.facts.values()) <= ids
    for e in b.graph.edges(include_patched=True):
        assert set(e.evidence) <= ids


def test_input_order_does_not_matter():
    fs = demo_findings()
    ref = build_graph(fs, site=SITE)
    for seed in range(5):
        sh = fs[:]
        random.Random(seed).shuffle(sh)
        b = build_graph(sh, site=SITE)
        assert b.facts == ref.facts
        assert [e.id for e in b.graph.edges(True)] == [e.id for e in ref.graph.edges(True)]
        assert list(b.fix_targets) == list(ref.fix_targets)


def test_rls_read_and_write_share_one_fix_and_one_table_node():
    r = mk("RLS-001", "db_table", "public.profiles", f"{SITE}/rest/v1/profiles")
    w = mk("RLS-003", "db_table", "public.profiles", f"{SITE}/rest/v1/profiles")
    b = build(r, w)
    key = "F-RLS-01@public.profiles"
    assert list(b.fix_targets) == [key]
    assert len(b.fix_targets[key].edge_ids) == 2
    assert ("table_writable_by", "public.profiles", "anon") in b.facts
    assert sum(1 for n in b.graph.nodes.values() if n.type == "db_table") == 1


def test_fixing_rls_removes_the_path_and_flips_nothing_else():
    b = build(mk("RLS-001", "db_table", "public.profiles", f"{SITE}/x"),
              mk("RLS-001", "db_table", "public.orders", f"{SITE}/y"))
    assert astar(b.graph).found
    g2 = b.graph.with_patched(b.graph.edges_for_fix("F-RLS-01@public.profiles"))
    assert astar(g2).nodes[-1] == "db:public.orders"
    g3 = g2.with_patched(g2.edges_for_fix("F-RLS-01@public.orders"))
    assert not astar(g3).found


def test_anon_shortcut_only_without_anon_key_finding():
    t = mk("RLS-001", "db_table", "public.t", f"{SITE}/x")
    assert ("internet", "role:anon", "grants") in {(e.src, e.dst, e.kind)
                                                   for e in build(t).graph.edges()}
    key = mk("BUN-003", "secret", "anon_key", f"{SITE}/m.js", jwt_role="anon")
    b = build(t, key)
    assert ("internet", "role:anon", "grants") not in {(e.src, e.dst, e.kind)
                                                       for e in b.graph.edges()}
    assert astar(b.graph).nodes[:3] == ["internet", "route:/", f"bundle:{SITE}/m.js"]


def test_service_role_bundle_key_is_full_takeover():
    b = build(mk("BUN-001", "secret", "svc", f"{SITE}/m.js", jwt_role="service_role"))
    assert ("full_db_takeover", "svc") in forward_chain(set(b.facts), RULES).facts
    res = astar(b.graph)
    assert res.nodes[-1] == "db:*" and "role:service_role" in res.nodes
    g2 = b.graph.with_patched(b.graph.edges_for_fix("F-ENV-01@svc"))
    assert not astar(g2).found


def test_bun002_opaque_secret_has_no_role():
    b = build(mk("BUN-002", "secret", "opaque", f"{SITE}/m.js"))
    assert not any(f[0] == "secret_role" for f in b.facts)
    assert "role:service_role" not in b.graph.nodes
    assert verdict(b.facts).verdict == "PASS"


def test_repo_secret_only_reachable_when_repo_public():
    priv = build(mk("SEC-001", "secret", "k", file=".env", jwt_role="service_role"))
    assert verdict(priv.facts).verdict == "BLOCK"          # fact still blocks (R05)
    assert not astar(priv.graph).found                     # but no internet path to it
    pub = build(mk("SEC-001", "secret", "k", file=".env", jwt_role="service_role",
                   repo_public=True))
    assert astar(pub.graph).found


def test_sec002_is_history_only_warning():
    b = build(mk("SEC-002", "secret", "old", file="a.js"))
    assert ("secret_in_git_history_only", "old") in b.facts
    assert verdict(b.facts).verdict == "WARN"


def test_auth002_route_path_and_fix_edge():
    b = build(mk("AUTH-002", "route", "/api/admin", file="a.ts", table="orders"))
    assert ("route_writes", "/api/admin", "public.orders") in b.facts
    assert astar(b.graph).nodes == ["internet", "route:/api/admin", "role:authenticated",
                                    "db:public.orders"]
    assert b.fix_targets["F-AUTH-01@/api/admin"].edge_ids == (
        "route:/api/admin->role:authenticated:bypasses_auth",)
    assert verdict(b.facts).verdict == "BLOCK"


def test_two_routes_have_independent_fixes():
    b = build(mk("AUTH-002", "route", "/a", file="a.ts", table="orders"),
              mk("AUTH-002", "route", "/b", file="b.ts", table="orders"))
    g = b.graph.with_patched(b.graph.edges_for_fix("F-AUTH-01@/a"))
    assert astar(g).found and "route:/b" in astar(g).nodes


def test_llm_chain_with_tool_and_pii():
    fs = [mk("LLM-001", "llm_endpoint", "/api/chat", f"{SITE}/api/chat"),
          mk("LLM-002", "llm_endpoint", "/api/chat", file="c.ts", table="notes",
             tool_access="write"),
          mk("LLM-003", "llm_endpoint", "/api/chat", file="d.ts", table="users")]
    b = build(*fs)
    v = verdict(b.facts)
    assert v.verdict == "BLOCK"
    assert {k.kind for k in b.graph.edges() if k.src == "llm:/api/chat"} == {"reads", "writes"}
    assert len(b.fix_targets) == 1 and len(b.fix_targets["F-LLM-01@/api/chat"].finding_ids) == 3


def test_aws_assets():
    b = build(mk("AWS-001", "aws_bucket", "uploads", conf=0.9),
              mk("AWS-002", "aws_sg", "sg-1", db_ref="rds-1"),
              mk("AWS-003", "aws_iam_role", "admin-role"))
    assert astar(b.graph).found
    assert {"aws_bucket:uploads", "aws_sg:sg-1", "aws_db:rds-1",
            "aws_iam_role:admin-role"} <= set(b.graph.nodes)
    kinds = {f[0] for f in b.facts}
    assert {"public_bucket", "bucket_sensitive", "sg_open_db", "iam_wildcard_assumable"} <= kinds
    assert verdict(b.facts).verdict == "BLOCK"


def test_site_wide_and_misc_facts():
    b = build(mk("HDR-001", "header", "csp", SITE), mk("XSS-001", "route", "/p", file="p.tsx"),
              mk("HDR-003", "header", "xfo", SITE), mk("CORS-001", "route", "/api", f"{SITE}/api"),
              mk("DEP-001", "dependency", "lodash@4.0.0", file="package.json"),
              mk("RATE-001", "route", "/login", f"{SITE}/login"),
              mk("RATE-002", "route", "/api/x", f"{SITE}/api/x", route_kind="login"))
    assert {("missing_csp", SITE), ("xss_sink", SITE), ("missing_frame_ancestors", SITE),
            ("cors_wildcard_credentials", "/api"), ("critical_dep_reachable", "lodash@4.0.0"),
            ("login_route", "/login"), ("missing_rate_limit", "/login"),
            ("login_route", "/api/x"), ("missing_rate_limit", "/api/x")} <= set(b.facts)
    out = verdict(b.facts)
    assert out.verdict == "WARN"
    derived = forward_chain(set(b.facts), RULES).facts
    assert ("xss_exploitable", SITE) in derived and ("credential_stuffing_risk", "/login") in derived


def test_effect_free_rules_and_unknown_rules():
    b = build(mk("SQLI-001", "route", "/q", file="q.ts"), mk("HDR-004", "header", "n", SITE))
    assert not b.facts and len(b.graph.edges()) == 0
    f = mk("HDR-002", "header", "h", SITE)
    unknown = f.model_copy(update={"rule_id": "ZZZ-999", "id": "f_" + "0" * 12})
    assert build(unknown).unmapped == ["ZZZ-999"]


def test_verified_fixed_findings_are_ignored():
    f = mk("RLS-001", "db_table", "public.t", f"{SITE}/x")
    b = build(f.model_copy(update={"state": "verified_fixed"}))
    assert not b.facts and not b.fix_targets


def test_fix_targets_cover_edge_free_fixes():
    b = build(mk("HDR-002", "header", "hsts", SITE), mk("DEP-001", "dependency", "x@1",
                                                          file="package.json"))
    assert set(b.fix_targets) == {"F-HDR-01@hsts", "F-DEP-01@x@1"}
    assert all(t.edge_ids == () for t in b.fix_targets.values())


def test_to_fixes_costs_hours_and_feeds_the_planner():
    b = build_graph(demo_findings(), site=SITE)
    fx = to_fixes(b, default_hours=0.5)
    assert {f.id for f in fx} == set(b.fix_targets)
    plan = plan_fixes(b.graph, fx, 2.0)
    assert plan.hours_used <= 2.0 and plan.residual_risk < plan.baseline_risk
    per = {fid: 1.0 for t in b.fix_targets.values() for fid in t.finding_ids}
    by_id = {f.id: f.hours for f in to_fixes(b, per)}
    assert by_id["F-LLM-01@/api/chat"] == 1.25        # max 1.0 + 25% of the other finding
    assert to_fixes(b, lambda fid: 0.25)[0].hours > 0


@pytest.mark.parametrize("perm", list(itertools.islice(itertools.permutations(range(4)), 6)))
def test_merge_is_commutative_for_duplicate_edges(perm):
    fs = [mk("RLS-001", "db_table", "public.t", f"{SITE}/a", conf=0.6),
          mk("RLS-001", "db_table", "public.t", f"{SITE}/b", conf=0.95),
          mk("RLS-002", "db_table", "public.t", f"{SITE}/c"),
          mk("RLS-003", "db_table", "public.t", f"{SITE}/d")]
    base = build(*fs)
    b = build(*[fs[i] for i in perm])
    assert [(e.id, e.effort, e.likelihood, e.evidence) for e in b.graph.edges(True)] == \
           [(e.id, e.effort, e.likelihood, e.evidence) for e in base.graph.edges(True)]
    reads = next(e for e in b.graph.edges() if e.kind == "reads")
    assert reads.likelihood == 0.95 and len(reads.evidence) == 2
