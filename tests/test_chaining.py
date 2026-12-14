from engine.core.chaining import RULES, forward_chain, prove, verdict
from engine.scenario import demo_facts


def test_34_rules_unique_ids():
    assert [r.id for r in RULES] == [f"R{i:02d}" for i in range(1, 35)]


def test_forward_derives_with_provenance():
    res = forward_chain(set(demo_facts()), RULES)
    f = ("public_pii_exposure", "public.profiles")
    assert f in res.facts and res.derived_by[f][0] == "R01"


def test_verdicts():
    assert verdict({}).verdict == "PASS"
    assert verdict({("missing_hsts", "u"): "f1"}).verdict == "WARN"
    assert verdict(demo_facts()).verdict == "BLOCK"


def test_rule_fixtures_blockers():
    cases = {
        "R04": {("secret_in_bundle", "s"): "a", ("secret_role", "s", "service_role"): "b"},
        "R05": {("secret_in_git", "s"): "a", ("secret_role", "s", "service_role"): "b"},
        "R03": {("rls_off", "t"): "a", ("table_writable_by", "t", "anon"): "b"},
        "R08": {("route_without_auth", "r"): "a", ("route_writes", "r", "t"): "b"},
        "R11": {("llm_route", "r"): "a", ("llm_injectable", "r"): "b", ("llm_has_tool", "r"): "c"},
        "R12": {("llm_route", "r"): "a", ("llm_injectable", "r"): "b",
                ("llm_has_pii_context", "r"): "c"},
        "R16": {("public_bucket", "b"): "a", ("bucket_sensitive", "b"): "b"},
        "R17": {("sg_open_db", "g"): "a"},
        "R18": {("iam_wildcard_assumable", "i"): "a"},
    }
    for rid, facts in cases.items():
        v = verdict(facts)
        assert v.verdict == "BLOCK", rid
        assert rid in {n.rule_id for p in v.proofs for n in _walk(p)}, rid


def test_rule_fixtures_warnings():
    cases = {
        "R09": {("login_route", "r"): "a", ("missing_rate_limit", "r"): "b"},
        "R13": {("cors_wildcard_credentials", "o"): "a"},
        "R14": {("missing_csp", "u"): "a", ("xss_sink", "u"): "b"},
        "R15": {("critical_dep_reachable", "p"): "a"},
        "R33": {("missing_frame_ancestors", "u"): "a"},
        "R34": {("secret_in_git_history_only", "s"): "a"},
    }
    for rid, facts in cases.items():
        v = verdict(facts)
        assert v.verdict == "WARN", rid
        assert rid in {n.rule_id for p in v.proofs for n in _walk(p)}, rid


def _walk(p):
    yield p
    for c in p.children:
        yield from _walk(c)


def test_proof_tree_grounded_in_finding_ids():
    p = prove(("launch_blocker", "service_key"), demo_facts(), RULES)
    assert p is not None
    assert all(leaf.finding_id for leaf in p.leaves())
    assert {"R19", "R04"} <= {n.rule_id for n in _walk(p)}


def test_unprovable_goal_and_depth_limit():
    assert prove(("launch_blocker", "x"), {}, RULES) is None
    assert prove(("launch_blocker", "service_key"), demo_facts(), RULES, depth=1) is None


def test_closed_world_no_facts_no_conclusions():
    assert forward_chain(set(), RULES).facts == set()
