"""Deliberately vulnerable demo target (synthetic data only)."""
from __future__ import annotations

from .planner import Fix
from .graph import Graph


def demo_graph() -> Graph:
    g = Graph()
    g.add_node("internet", "internet")
    g.add_node("route:/", "route")
    g.add_node("bundle:main.js", "bundle")
    g.add_node("secret:anon_key", "secret", kind="anon_jwt")
    g.add_node("secret:service_role_key", "secret", kind="service_role_jwt")
    g.add_node("role:anon", "role")
    g.add_node("role:authenticated", "role")
    g.add_node("role:service_role", "role")
    g.add_node("route:/api/admin", "route")
    g.add_node("llm:/api/chat", "llm_endpoint")
    g.add_node("db:profiles", "db_table", pii=True, sensitivity=0.9, crown_jewel=True)
    g.add_node("db:orders", "db_table", pii=False, sensitivity=0.7, crown_jewel=True)
    g.add_node("db:payments", "db_table", pii=True, sensitivity=1.0, crown_jewel=True)

    g.add_edge("internet", "route:/", "exposes", 1, 1.0, ("f_home",))
    g.add_edge("route:/", "bundle:main.js", "exposes", 1, 1.0, ("f_home",))
    g.add_edge("bundle:main.js", "secret:anon_key", "leaks", 1, 1.0, ("f_anon",))
    g.add_edge("secret:anon_key", "role:anon", "grants", 1, 1.0, ("f_anon",))
    g.add_edge("role:anon", "db:profiles", "reads", 2, 0.95, ("f_rls_profiles",), ("F-RLS-01a",))
    g.add_edge("role:anon", "db:orders", "reads", 3, 0.9, ("f_rls_orders",), ("F-RLS-01b",))
    g.add_edge("bundle:main.js", "secret:service_role_key", "leaks", 4, 0.6,
               ("f_service",), ("F-ENV-01",))
    g.add_edge("secret:service_role_key", "role:service_role", "grants", 1, 1.0, ("f_service",))
    g.add_edge("role:service_role", "db:payments", "reads", 1, 1.0, ("f_service",))
    g.add_edge("role:service_role", "db:profiles", "reads", 1, 1.0, ("f_service",))
    g.add_edge("internet", "route:/api/admin", "exposes", 1, 1.0, ("f_admin",))
    g.add_edge("route:/api/admin", "role:authenticated", "bypasses_auth", 3, 0.8,
               ("f_admin",), ("F-AUTH-01",))
    g.add_edge("role:authenticated", "db:orders", "reads", 1, 1.0, ("f_admin",))
    g.add_edge("internet", "llm:/api/chat", "injects", 6, 0.4, ("f_llm",), ("F-LLM-01",))
    g.add_edge("llm:/api/chat", "db:payments", "reads", 2, 0.5, ("f_llm",), ("F-LLM-01",))
    return g


def demo_fixes() -> list[Fix]:
    return [
        Fix("F-RLS-01a", "Enable RLS on profiles", 0.5),
        Fix("F-RLS-01b", "Enable RLS on orders", 0.5),
        Fix("F-ENV-01", "Remove service_role key from client bundle", 1.0),
        Fix("F-AUTH-01", "Add auth check to /api/admin", 1.5),
        Fix("F-LLM-01", "Harden LLM chat endpoint", 2.0),
        Fix("F-HDR-01", "Add security headers", 0.5),
    ]


def demo_facts() -> dict:
    """fact -> finding id that grounds it."""
    return {
        ("table_readable_by", "public.profiles", "anon"): "f_rls_profiles",
        ("table_has_pii", "public.profiles"): "f_rls_profiles",
        ("rls_off", "public.profiles"): "f_rls_profiles",
        ("table_readable_by", "public.orders", "anon"): "f_rls_orders",
        ("rls_off", "public.orders"): "f_rls_orders",
        ("secret_in_bundle", "service_key"): "f_service",
        ("secret_role", "service_key", "service_role"): "f_service",
        ("anon_key_in_bundle",): "f_anon",
        ("route_without_auth", "/api/admin"): "f_admin",
        ("route_writes", "/api/admin", "public.orders"): "f_admin",
        ("missing_hsts", "https://demo.example"): "f_hdr1",
    }


def plateau_scenario() -> tuple[Graph, list[Fix]]:
    """Two parallel paths to one crown jewel: fixing only one changes nothing, so a greedy
    ratio planner stalls. A 0.3-impact distractor has a positive-gain cheap fix that lures it.
    Budget 2.5h: optimum = distractor + both path fixes."""
    g = Graph()
    g.add_node("internet", "internet")
    g.add_node("route:/a", "route")
    g.add_node("route:/b", "route")
    g.add_node("route:/c", "route")
    g.add_node("db:main", "db_table", sensitivity=1.0, crown_jewel=True)
    g.add_node("db:minor", "db_table", sensitivity=0.3, crown_jewel=True)
    g.add_edge("internet", "route:/a", "exposes", 1, 1.0)
    g.add_edge("internet", "route:/b", "exposes", 1, 1.0)
    g.add_edge("internet", "route:/c", "exposes", 1, 1.0)
    g.add_edge("route:/a", "db:main", "reads", 2, 0.9, (), ("F-A",))
    g.add_edge("route:/b", "db:main", "reads", 2, 0.9, (), ("F-B",))
    g.add_edge("route:/c", "db:minor", "reads", 2, 0.9, (), ("F-C",))
    fixes = [Fix("F-A", "Lock down route A", 1.0), Fix("F-B", "Lock down route B", 1.0),
             Fix("F-C", "Lock down route C (minor table)", 0.5)]
    return g, fixes


def demo_findings(audit_id: str = "a_demo"):
    """Normalized findings for the demo target (synthetic). Feeds `graph_builder.build_graph`;
    mirrors `demo_graph()` / `demo_facts()` but derived from sensor-shaped input."""
    from .catalog import load_catalog
    from .models import Asset, Evidence, Location, RawFinding, normalize

    base = "https://demo.example"

    def raw(rule, title, atype, ref, url=None, file=None, line=None, conf=0.9, **ev):
        details = ev.pop("details", {})
        return RawFinding(source=f"sensor.{rule.split('-')[0].lower()}", rule_id=rule,
                          title=title, asset=Asset(type=atype, ref=ref),
                          location=Location(url=url, file=file, line=line),
                          evidence=Evidence(details=details, **ev), confidence=conf)

    raws = [
        raw("BUN-003", "Anon key in bundle", "secret", "anon_key", f"{base}/_next/main.js",
            confirmed=True, details={"jwt_role": "anon"}),
        raw("RLS-001", "profiles readable by anon", "db_table", "public.profiles",
            f"{base}/rest/v1/profiles", confirmed=True, readable=True,
            columns=["id", "email", "phone"], conf=0.95),
        raw("RLS-002", "profiles RLS off", "db_table", "public.profiles",
            f"{base}/rest/v1/profiles", confirmed=True),
        raw("RLS-001", "orders readable by anon", "db_table", "public.orders",
            f"{base}/rest/v1/orders", confirmed=True, readable=True, columns=["id", "total"],
            conf=0.9),
        raw("BUN-001", "service_role key in bundle", "secret", "service_key",
            f"{base}/_next/main.js", confirmed=True, conf=0.6,
            details={"jwt_role": "service_role"}),
        raw("AUTH-002", "admin route writes orders without auth", "route", "/api/admin",
            file="app/api/admin/route.ts", line=12, conf=0.8,
            details={"table": "orders"}),
        raw("LLM-001", "chat endpoint injectable", "llm_endpoint", "/api/chat",
            f"{base}/api/chat", conf=0.4),
        raw("LLM-003", "chat prompt holds payments", "llm_endpoint", "/api/chat",
            file="app/api/chat/route.ts", line=30, conf=0.5, details={"table": "payments"}),
        raw("HDR-002", "HSTS missing", "header", "strict-transport-security", base, conf=0.99),
    ]
    return normalize(raws, audit_id, catalog=load_catalog().rules)
