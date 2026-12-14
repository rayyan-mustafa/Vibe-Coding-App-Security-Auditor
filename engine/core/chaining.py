""" rule-based expert system forward and backward chaining  (34 rules, R01-R34).
"""
from __future__ import annotations

from dataclasses import dataclass

# Each Fact is a tuple like ("secret_in_bundle", "s1") or ("launch_blocker", "s1").
Fact = tuple[str, ...]


@dataclass(frozen=True)
class Rule:
    """Horn clause: IF all `premises` hold THEN `conclusion` holds."""
    id: str
    premises: tuple[Fact, ...]
    conclusion: Fact
    note: str = ""


def is_var(x: str) -> bool:
    """Variables in rules start with '?' (e.g., '?t' for table, '?s' for secret)."""
    return isinstance(x, str) and x.startswith("?")


def walk(x, b: dict):
    """Follow variable bindings in substitution dict `b` until reaching a ground constant."""
    #? x -> ?Y->uSERS
    while is_var(x) and x in b:
        x = b[x]
    return x


def unify(a: Fact, c: Fact, b: dict) -> dict | None:
    """Robinson unification: match two Fact tuples under bindings `b`, returning updated dict or None."""
    if len(a) != len(c):
        return None
    b = dict(b)

    for x, y in zip(a, c): #comparing both tuple elements position by postion 
        x, y = walk(x, b), walk(y, b)
        if x == y:
            continue
        #if anything is variable then it wil bind with other
        if is_var(x):
            b[x] = y
        elif is_var(y):
            b[y] = x
        else:
            return None                         # Constant mismatch -> unification fails
    return b


def subst(p: Fact, b: dict) -> Fact:
    """Apply variable bindings `b` to replace every bound variable in Fact `p`."""
    return tuple(walk(x, b) for x in p)


def _matches(premises, facts, b):
    """Recursively find all variable bindings `b` that satisfy every premise in `premises`."""
    if not premises:
        yield b
        return
    first, rest = premises[0], premises[1:]
    for f in facts:
        nb = unify(first, f, b)
        if nb is not None:
            yield from _matches(rest, facts, nb)


@dataclass
class ForwardResult:
    """Output of forward chaining: all derived facts plus provenance (`rule_id`, premises)."""
    facts: set[Fact]
    derived_by: dict[Fact, tuple[str, tuple[Fact, ...]]]


def forward_chain(facts, rules: list[Rule]) -> ForwardResult:
    """Data-driven inference: repeatedly fire rules until a fixed point (no new facts added)."""
    known = set(facts)
    derived: dict[Fact, tuple[str, tuple[Fact, ...]]] = {}
    changed = True
    while changed:
        changed = False
        for r in rules:
            for b in list(_matches(r.premises, sorted(known), {})):
                concl = subst(r.conclusion, b)
                # Only add fully ground conclusions that are not already known.
                if any(is_var(x) for x in concl) or concl in known:
                    continue
                known.add(concl)
                derived[concl] = (r.id, tuple(subst(p, b) for p in r.premises))
                changed = True
    return ForwardResult(known, derived)


@dataclass
class Proof:
    """Explainable derivation tree node produced by backward chaining."""
    goal: Fact
    rule_id: str | None                         # None if leaf fact from a sensor
    children: tuple[Proof, ...] = ()
    finding_id: str | None = None               # Links leaf directly to UI Finding ID

    def leaves(self) -> list[Proof]:
        """Return all ground sensor facts at the bottom of this proof tree."""
        if not self.children:
            return [self]
        return [leaf for c in self.children for leaf in c.leaves()]

    def to_dict(self) -> dict:
        """Serialize Proof tree to JSON for the FastAPI `/verdict` and Web Inspector."""
        return {"goal": list(self.goal), "rule": self.rule_id, "finding_id": self.finding_id,
                "children": [c.to_dict() for c in self.children]}


def _rename(r: Rule, n: int) -> Rule:
    """Standardize apart: append `#n` to variables so recursive rule calls never collide."""
    def rn(p: Fact) -> Fact:
        return tuple(f"{x}#{n}" if is_var(x) else x for x in p)
    return Rule(r.id, tuple(rn(p) for p in r.premises), rn(r.conclusion), r.note)


def _solve(goal: Fact, b: dict, facts: dict, rules, depth: int, ctr: list[int]):
    """Depth-bounded backward-chaining solver (SLD resolution)."""
    g = subst(goal, b)
    # Base case: check if `g` unifies directly with any known ground sensor fact.
    for f, fid in facts.items():
        nb = unify(g, f, b)
        if nb is not None:
            yield nb, Proof(f, None, (), fid)
    if depth <= 0:
        return
    # Recursive step: try every rule whose conclusion unifies with `g`, then prove all its premises.
    for r in rules:
        ctr[0] += 1
        rr = _rename(r, ctr[0])
        nb = unify(g, rr.conclusion, b)
        if nb is None:
            continue
        for fb, kids in _solve_all(list(rr.premises), nb, facts, rules, depth - 1, ctr):
            yield fb, Proof(subst(rr.conclusion, fb), rr.id, tuple(kids))


def _solve_all(goals, b, facts, rules, depth, ctr):
    """Prove a conjunction of sub-goals left-to-right, threading variable bindings `b`."""
    if not goals:
        yield b, []
        return
    for b1, p1 in _solve(goals[0], b, facts, rules, depth, ctr):
        for b2, rest in _solve_all(goals[1:], b1, facts, rules, depth, ctr):
            yield b2, [p1] + rest


def prove(goal: Fact, facts, rules: list[Rule], depth: int = 12) -> Proof | None:
    """Backward chaining entry point. Returns first complete Proof tree or None."""
    if not isinstance(facts, dict):
        facts = {f: None for f in facts}
    for b, proof in _solve(goal, {}, facts, rules, depth, [0]):
        return Proof(subst(proof.goal, b), proof.rule_id, proof.children, proof.finding_id)
    return None


def _r(i: int, premises, conclusion, note: str = "") -> Rule:
    """Helper to construct rule R01..R34 with zero-padded ID."""
    return Rule(f"R{i:02d}", tuple(premises), conclusion, note)


# 9 conditions that immediately BLOCK launch (R19–R27).
BLOCKER_SOURCES = ["full_db_takeover", "public_pii_exposure", "public_data_tampering",
                   "unauth_data_write", "llm_data_leak", "llm_tool_abuse",
                   "cloud_data_exposure", "database_internet_exposed",
                   "cloud_privilege_escalation"]
# 4 intermediate conditions that trigger launch warnings (R28–R31).
WARNING_SOURCES = ["credential_stuffing_risk", "xss_exploitable",
                   "known_vuln_exposure", "cross_origin_data_read"]


def build_rules() -> list[Rule]:
    """Build the complete 34-rule security knowledge base (R01–R34)."""
    t, r, s = "?t", "?r", "?s"
    rules = [
        _r(1, [("table_readable_by", t, "anon"), ("table_has_pii", t)], ("public_pii_exposure", t)),
        _r(2, [("rls_off", t), ("table_readable_by", t, "anon")], ("broken_access_control", t)),
        _r(3, [("rls_off", t), ("table_writable_by", t, "anon")], ("public_data_tampering", t)),
        _r(4, [("secret_in_bundle", s), ("secret_role", s, "service_role")],
           ("full_db_takeover", s)),
        _r(5, [("secret_in_git", s), ("secret_role", s, "service_role")],
           ("full_db_takeover", s)),
        _r(6, [("anon_key_in_bundle",), ("broken_access_control", t)],
           ("exploitable_without_login", t)),
        _r(7, [("anon_key_in_repo",), ("broken_access_control", t)],
           ("exploitable_without_login", t)),
        _r(8, [("route_without_auth", r), ("route_writes", r, t)], ("unauth_data_write", r)),
        _r(9, [("login_route", r), ("missing_rate_limit", r)], ("credential_stuffing_risk", r)),
        _r(10, [("llm_route", r), ("llm_injectable", r)], ("llm_prompt_injection", r)),
        _r(11, [("llm_prompt_injection", r), ("llm_has_tool", r)], ("llm_tool_abuse", r)),
        _r(12, [("llm_prompt_injection", r), ("llm_has_pii_context", r)], ("llm_data_leak", r)),
        _r(13, [("cors_wildcard_credentials", "?o")], ("cross_origin_data_read", "?o")),
        _r(14, [("missing_csp", "?u"), ("xss_sink", "?u")], ("xss_exploitable", "?u")),
        _r(15, [("critical_dep_reachable", "?p")], ("known_vuln_exposure", "?p")),
        _r(16, [("public_bucket", "?b"), ("bucket_sensitive", "?b")],
           ("cloud_data_exposure", "?b")),
        _r(17, [("sg_open_db", "?g")], ("database_internet_exposed", "?g")),
        _r(18, [("iam_wildcard_assumable", "?i")], ("cloud_privilege_escalation", "?i")),
    ]
    # R19–R27: Promote severe threats to `launch_blocker`.
    for i, src in enumerate(BLOCKER_SOURCES, start=19):
        rules.append(_r(i, [(src, "?x")], ("launch_blocker", "?x")))
    # R28–R31: Promote moderate threats to `launch_warning`.
    for i, src in enumerate(WARNING_SOURCES, start=28):
        rules.append(_r(i, [(src, "?x")], ("launch_warning", "?x")))
    # R32–R34: Direct security hygiene warnings (HSTS, clickjacking frame-ancestors, git history).
    rules.append(_r(32, [("missing_hsts", "?u")], ("launch_warning", "?u")))
    rules.append(_r(33, [("missing_frame_ancestors", "?u")], ("launch_warning", "?u")))
    rules.append(_r(34, [("secret_in_git_history_only", s)], ("launch_warning", s)))
    return rules


RULES = build_rules()


@dataclass
class Verdict:
    """Final launch decision with lists of derived blockers/warnings and Proof trees."""
    verdict: str
    blockers: list[Fact]
    warnings: list[Fact]
    proofs: list[Proof]


def verdict(facts, rules: list[Rule] | None = None) -> Verdict:
    """Compute BLOCK / WARN / PASS using forward chaining, then build Proof trees via backward chaining."""
    rules = rules or RULES
    fdict = facts if isinstance(facts, dict) else {f: None for f in facts}
    res = forward_chain(set(fdict), rules)
    blockers = sorted(f for f in res.facts if f[0] == "launch_blocker")
    warnings = sorted(f for f in res.facts if f[0] == "launch_warning")
    v = "BLOCK" if blockers else "WARN" if warnings else "PASS"
    # Explain each blocker (or warning if no blockers) back to raw findings.
    proofs = [p for g in (blockers or warnings) if (p := prove(g, fdict, rules))]
    return Verdict(v, blockers, warnings, proofs)
