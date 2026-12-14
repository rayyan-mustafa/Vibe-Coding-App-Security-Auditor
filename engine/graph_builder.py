"""Graph builder (spec sections 4 and 5): `Finding`s -> attack graph + expert-system facts.

Pure and deterministic: findings are processed in id order and every merge rule is commutative,
so the result never depends on input order. Two outputs come from one pass:

* a `Graph` (nodes/edges of spec section 4) for BFS/DFS/A*/minimax, and
* a `facts` dict (fact tuple -> grounding finding id) for the chaining expert system.

Sensor contract used here (all via `Evidence.details`, which only holds scalars):

    RLS-*   asset.ref = "public.<table>"; evidence.columns drive sensitivity
    BUN-001/BUN-002/CODE-001/SEC-001/SEC-002   details["jwt_role"] = service_role | anon
    AUTH-002  details["table"]      table written without auth
    LLM-002   details["table"] (+ details["tool_access"] = "write")  table the tool touches
    LLM-003   details["table"]      table whose rows enter the prompt context
    RATE-*    details["route_kind"] = "login" marks a login route
    SEC-*     details["repo_public"] = True if the repo can be read by anyone
    AWS-002   details["db_ref"]     database behind the open security group

Fix keys: every finding whose rule has a catalog `fix_id` gets the key `"<fix_id>@<asset ref>"`
(one concrete fix per asset, e.g. `F-RLS-01@public.profiles`). Edges the fix would remove carry
that key in `fix_ids`; `Build.fix_targets` lists every key, including fixes that remove no edge
(headers, rate limits, ...), so the UI can still order them.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .planner import Fix
from .catalog import Catalog, load_catalog
from .core.chaining import Fact
from .graph import Graph
from .models import Finding

ANON, AUTHED, SERVICE = "role:anon", "role:authenticated", "role:service_role"
ALL_TABLES = "db:*"
HOME = "route:/"

# Every catalog rule must appear in exactly one of these (a test enforces it).
GRAPH_RULES = frozenset({
    "RLS-001", "RLS-003", "BUN-001", "BUN-002", "BUN-003", "CODE-001", "SEC-001", "SEC-003",
    "AUTH-001", "AUTH-002", "LLM-001", "LLM-002", "LLM-003", "AWS-001", "AWS-002", "AWS-003",
})
FACT_ONLY_RULES = frozenset({
    "RLS-002", "SEC-002", "XSS-001", "HDR-001", "HDR-002", "HDR-003", "CORS-001",
    "RATE-001", "RATE-002", "DEP-001",
})
NO_EFFECT_RULES = frozenset({
    "SQLI-001",   # no R01-R34 rule consumes it (see catalog notes)
    "HDR-004",    # nosniff: no verdict rule
})
HANDLED_RULES = GRAPH_RULES | FACT_ONLY_RULES | NO_EFFECT_RULES


@dataclass(frozen=True)
class FixTarget:
    key: str                    # "F-RLS-01@public.profiles"
    fix_id: str                 # catalog id, e.g. "F-RLS-01"
    asset_ref: str
    finding_ids: tuple[str, ...]
    title: str
    edge_ids: tuple[str, ...]   # graph edges this fix removes (may be empty)


@dataclass
class Build:
    graph: Graph
    facts: dict[Fact, str]
    fix_targets: dict[str, FixTarget]
    unmapped: list[str] = field(default_factory=list)  # rule ids this builder does not know


# ---------------------------------------------------------------- helpers


def table_ref(name: str) -> str:
    return name if "." in name else f"public.{name}"


def _detail(f: Finding, key: str):
    return f.evidence.details.get(key)


class _Acc:
    """Accumulates nodes/edges with commutative merges, then freezes into a `Graph`."""

    def __init__(self) -> None:
        self.nodes: dict[str, tuple[str, dict]] = {}
        self.edges: dict[tuple[str, str, str], dict] = {}
        self.facts: dict[Fact, str] = {}
        self.anon_users: set[str] = set()   # findings that need the anon role

    def node(self, id: str, type: str, **props) -> str:
        if id not in self.nodes:
            self.nodes[id] = (type, dict(props))
        else:
            cur = self.nodes[id][1]
            for k, v in props.items():
                if k == "sensitivity":
                    cur[k] = max(cur.get(k, 0.0), v)
                elif k in ("pii", "crown_jewel"):
                    cur[k] = bool(cur.get(k)) or bool(v)
                else:
                    cur.setdefault(k, v)
        return id

    def edge(self, src: str, dst: str, kind: str, fid: str, effort: int = 1,
             likelihood: float = 1.0, fix: str | None = None) -> None:
        e = self.edges.setdefault((src, dst, kind), {
            "effort": effort, "likelihood": likelihood, "evidence": set(), "fix": set()})
        e["effort"] = min(e["effort"], effort)
        e["likelihood"] = max(e["likelihood"], likelihood)
        e["evidence"].add(fid)
        if fix:
            e["fix"].add(fix)

    def fact(self, fact: Fact, fid: str) -> None:
        cur = self.facts.get(fact)
        if cur is None or fid < cur:        # smallest id wins: order independent
            self.facts[fact] = fid


def _effort(f: Finding) -> int:
    return max(1, min(10, f.features.exploit_complexity))


def _is_pii(f: Finding) -> bool:
    d = _detail(f, "pii")
    return bool(d) if d is not None else f.features.data_sensitivity >= 0.9


# ---------------------------------------------------------------- per-rule handlers


def _table(a: _Acc, ref: str, f: Finding) -> str:
    sens = f.features.data_sensitivity
    return a.node(f"db:{ref}", "db_table", pii=_is_pii(f), sensitivity=sens, crown_jewel=True)


def _anon_role(a: _Acc, fid: str) -> None:
    a.node(ANON, "role")
    a.anon_users.add(fid)


def _home_to_bundle(a: _Acc, bundle: str, fid: str) -> None:
    a.node("internet", "internet")
    a.node(HOME, "route")
    a.node(bundle, "bundle")
    a.edge("internet", HOME, "exposes", fid)
    a.edge(HOME, bundle, "exposes", fid)


def _role_of(f: Finding, default: str = "") -> str:
    return str(_detail(f, "jwt_role") or default).lower()


def _secret_chain(a: _Acc, f: Finding, secret_ref: str, where: str, fix: str | None,
                  role: str) -> None:
    """internet -> (bundle | repo) -> secret -> role, shared by BUN/CODE/SEC rules."""
    sid = f"secret:{secret_ref}"
    a.node(sid, "secret", kind=f"{role or 'opaque'}_key")
    if where == "bundle":
        bid = f"bundle:{f.location.url or f.location.file or f.asset.ref}"
        _home_to_bundle(a, bid, f.id)
        src = bid
    else:  # repo
        rid = a.node("repo:origin", "repo")
        if _detail(f, "repo_public"):
            a.node("internet", "internet")
            a.edge("internet", rid, "exposes", f.id, 3, 0.5)
        src = rid
    a.edge(src, sid, "leaks", f.id, _effort(f), f.confidence, fix)
    if role in ("service_role", "anon", "authenticated"):
        a.node(f"role:{role}", "role")
        a.edge(sid, f"role:{role}", "grants", f.id)


def _apply(a: _Acc, f: Finding, fix: str | None, site: str) -> None:
    r, ref, fid = f.rule_id, f.asset.ref, f.id
    a.node("internet", "internet")

    if r in ("RLS-001", "RLS-003"):
        t = table_ref(ref)
        node = _table(a, t, f)
        _anon_role(a, fid)
        kind = "reads" if r == "RLS-001" else "writes"
        a.edge(ANON, node, kind, fid, _effort(f), f.confidence, fix)
        fact = "table_readable_by" if r == "RLS-001" else "table_writable_by"
        a.fact((fact, t, "anon"), fid)
        if r == "RLS-001" and _is_pii(f):
            a.fact(("table_has_pii", t), fid)
    elif r == "RLS-002":
        a.fact(("rls_off", table_ref(ref)), fid)
        _table(a, table_ref(ref), f)
    elif r in ("BUN-001", "BUN-002", "CODE-001"):
        secret_ref = ref if r != "CODE-001" else f"service_role@{ref}"
        role = _role_of(f, "" if r == "BUN-002" else "service_role")
        _secret_chain(a, f, secret_ref, "bundle", fix, role)
        a.fact(("secret_in_bundle", secret_ref), fid)
        if role:
            a.fact(("secret_role", secret_ref, role), fid)
    elif r == "BUN-003":
        _secret_chain(a, f, "anon_key", "bundle", None, "anon")
        a.fact(("anon_key_in_bundle",), fid)
    elif r == "SEC-003":
        _secret_chain(a, f, "anon_key", "repo", None, "anon")
        a.fact(("anon_key_in_repo",), fid)
    elif r == "SEC-001":
        role = _role_of(f)
        _secret_chain(a, f, ref, "repo", fix, role)
        a.fact(("secret_in_git", ref), fid)
        if role:
            a.fact(("secret_role", ref, role), fid)
    elif r == "SEC-002":
        a.fact(("secret_in_git_history_only", ref), fid)
    elif r in ("AUTH-001", "AUTH-002"):
        rid = a.node(f"route:{ref}", "route")
        a.edge("internet", rid, "exposes", fid)
        a.node(AUTHED, "role")
        a.edge(rid, AUTHED, "bypasses_auth", fid, _effort(f), f.confidence, fix)
        a.fact(("route_without_auth", ref), fid)
        tbl = _detail(f, "table")
        if r == "AUTH-002" and tbl:
            t = table_ref(str(tbl))
            node = a.node(f"db:{t}", "db_table", sensitivity=f.features.data_sensitivity,
                          crown_jewel=True)
            a.edge(AUTHED, node, "writes", fid)
            a.fact(("route_writes", ref, t), fid)
    elif r in ("LLM-001", "LLM-002", "LLM-003"):
        lid = a.node(f"llm:{ref}", "llm_endpoint")
        a.fact(("llm_route", ref), fid)
        if r == "LLM-001":
            a.edge("internet", lid, "injects", fid, _effort(f), f.confidence, fix)
            a.fact(("llm_injectable", ref), fid)
        elif r == "LLM-002":
            a.fact(("llm_has_tool", ref), fid)
        else:
            a.fact(("llm_has_pii_context", ref), fid)
        tbl = _detail(f, "table")
        if r != "LLM-001" and tbl:
            t = table_ref(str(tbl))
            node = a.node(f"db:{t}", "db_table", sensitivity=f.features.data_sensitivity,
                          crown_jewel=True)
            kind = "writes" if _detail(f, "tool_access") == "write" else "reads"
            a.edge(lid, node, kind, fid, _effort(f), f.confidence, fix)
    elif r == "AWS-001":
        bid = a.node(f"aws_bucket:{ref}", "aws_bucket", sensitivity=f.features.data_sensitivity,
                     crown_jewel=True)
        a.edge("internet", bid, "exposes", fid, _effort(f), f.confidence, fix)
        a.fact(("public_bucket", ref), fid)
        a.fact(("bucket_sensitive", ref), fid)
    elif r == "AWS-002":
        sid = a.node(f"aws_sg:{ref}", "aws_sg")
        a.edge("internet", sid, "network_reaches", fid, _effort(f), f.confidence, fix)
        db = _detail(f, "db_ref")
        if db:
            did = a.node(f"aws_db:{db}", "aws_db", sensitivity=f.features.data_sensitivity,
                         crown_jewel=True)
            a.edge(sid, did, "network_reaches", fid, 1, 1.0)
        a.fact(("sg_open_db", ref), fid)
    elif r == "AWS-003":
        a.node(f"aws_iam_role:{ref}", "aws_iam_role")
        a.fact(("iam_wildcard_assumable", ref), fid)
    elif r == "XSS-001":
        a.fact(("xss_sink", site), fid)
    elif r == "HDR-001":
        a.fact(("missing_csp", site), fid)
    elif r == "HDR-002":
        a.fact(("missing_hsts", site), fid)
    elif r == "HDR-003":
        a.fact(("missing_frame_ancestors", site), fid)
    elif r == "CORS-001":
        a.fact(("cors_wildcard_credentials", ref), fid)
    elif r in ("RATE-001", "RATE-002"):
        if r == "RATE-001" or _detail(f, "route_kind") == "login":
            a.fact(("login_route", ref), fid)
        a.fact(("missing_rate_limit", ref), fid)
    elif r == "DEP-001":
        a.fact(("critical_dep_reachable", ref), fid)


# ---------------------------------------------------------------- public API


def build_graph(findings: Iterable[Finding], *, site: str = "site",
                catalog: Catalog | None = None) -> Build:
    """Findings -> (graph, chaining facts, fix targets). `site` is the base URL used as the
    subject of site-wide facts (headers, XSS sink)."""
    cat = catalog or load_catalog()
    acc = _Acc()
    acc.node("internet", "internet")
    unmapped: list[str] = []
    fix_of: dict[str, tuple[str, str, str]] = {}   # finding id -> (key, fix_id, ref)
    by_key: dict[str, list[Finding]] = {}

    live = sorted((f for f in findings if f.state == "open"), key=lambda f: f.id)
    for f in live:
        if f.rule_id not in HANDLED_RULES:
            if f.rule_id not in unmapped:
                unmapped.append(f.rule_id)
            continue
        rule = cat.rules.get(f.rule_id)
        key = None
        if rule and rule.fix_id:
            key = f"{rule.fix_id}@{f.asset.ref}"
            fix_of[f.id] = (key, rule.fix_id, f.asset.ref)
            by_key.setdefault(key, []).append(f)
        _apply(acc, f, key, site)

    # Reaching the anon role needs the public anon key. If no BUN-003/SEC-003 finding put the key
    # in the graph, the probe itself proves the attacker can obtain it (S3 used it), so the role
    # is grantable straight from the internet. Unfixable edge, evidence = the probing findings.
    if "secret:anon_key" not in acc.nodes:
        for fid in sorted(acc.anon_users):
            acc.edge("internet", ANON, "grants", fid, 2, 0.9)

    # service_role reaches every table: known ones explicitly, plus an "all tables" crown jewel.
    if SERVICE in acc.nodes:
        svc_ev = sorted({fid for (_, d, k), e in acc.edges.items()
                         if d == SERVICE and k == "grants" for fid in e["evidence"]})
        acc.node(ALL_TABLES, "db_table", pii=True, sensitivity=1.0, crown_jewel=True,
                 all_tables=True)
        for n in sorted(n for n, (t, _) in acc.nodes.items() if t == "db_table"):
            for fid in svc_ev:
                acc.edge(SERVICE, n, "reads", fid)

    g = Graph()
    for nid in sorted(acc.nodes, key=lambda n: (n != "internet", n)):
        typ, props = acc.nodes[nid]
        g.add_node(nid, typ, **props)
    for (src, dst, kind) in sorted(acc.edges):
        e = acc.edges[(src, dst, kind)]
        if src in g.nodes and dst in g.nodes:
            g.add_edge(src, dst, kind, e["effort"], min(1.0, e["likelihood"]),
                       tuple(sorted(e["evidence"])), tuple(sorted(e["fix"])))

    targets_out: dict[str, FixTarget] = {}
    for key in sorted(by_key):
        fs = by_key[key]
        _, fix_id, ref = fix_of[fs[0].id]
        title = cat.rules[fs[0].rule_id].title
        targets_out[key] = FixTarget(key, fix_id, ref, tuple(sorted(f.id for f in fs)), title,
                                     tuple(sorted(g.edges_for_fix(key))))
    return Build(g, dict(acc.facts), targets_out, unmapped)


def fix_cost(hours: Iterable[float]) -> float:
    """One fix closing several findings costs the largest estimate plus 25% of the others (they
    are usually the same change, e.g. one SQL migration for 'RLS off' and 'anon can read')."""
    hs = sorted(hours, reverse=True)
    return round(hs[0] + 0.25 * sum(hs[1:]), 4) if hs else 0.0


def to_fixes(build: Build, hours_by_finding: Callable[[str], float] | dict[str, float] | None = None,
             default_hours: float = 0.5) -> list[Fix]:
    """Planner `Fix` list. A fix costs `fix_cost` of its findings' predicted hours (e.g. from
    `predict_hours`); `default_hours` is used per finding when no estimate is given."""
    def h(fid: str) -> float:
        if hours_by_finding is None:
            return default_hours
        if callable(hours_by_finding):
            return float(hours_by_finding(fid))
        return float(hours_by_finding.get(fid, default_hours))
    return [Fix(t.key, f"{t.title} ({t.asset_ref})", fix_cost(h(i) for i in t.finding_ids))
            for t in build.fix_targets.values()]
