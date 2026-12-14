"""Tests for M4: per-rule fix prompts (all 28 rules), deterministic PR templates, and affected-only rescan."""
from __future__ import annotations

import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from api import fixes, narrative
from api.app import create_app
from engine.catalog import load_catalog
from engine.graph_builder import FixTarget
from engine.models import Asset, Evidence, Features, Finding, Location
from sensors.source import SensorSource


def _mk_finding(rule_id: str, asset_ref: str = "public.profiles",
                columns: list[str] | None = None, file: str | None = "app/page.tsx",
                line: int | None = 12) -> Finding:
    return Finding(
        id="f_" + hashlib.sha1(rule_id.encode()).hexdigest()[:12],
        audit_id="a_test",
        source="S4",
        rule_id=rule_id,
        title=f"Test {rule_id}",
        asset=Asset(type="db_table" if rule_id.startswith("RLS") else "route", ref=asset_ref),
        location=Location(url="https://demo.example", file=file, line=line),
        evidence=Evidence(redacted=True, columns=columns or []),
        cwe="CWE-862",
        asvs="V4.1.1",
        confidence=0.9,
        severity_raw=3,
        features=Features(exposure=1.0, data_sensitivity=0.8, auth_required=0,
                          exploit_complexity=1, evidence_confirmed=1, asset_type="route"),
    )


def test_every_catalog_rule_has_tailored_prompt() -> None:
    cat = load_catalog()
    for rule_id, rule in cat.rules.items():
        step = narrative.rule_step(rule_id, "demo_asset")
        assert not step.startswith("Remediate "), f"missing rule step for {rule_id}"
        if rule.fix_id:
            ft = FixTarget(key=f"{rule.fix_id}@demo_asset", fix_id=rule.fix_id,
                           title=rule.title, asset_ref="demo_asset",
                           edge_ids=(), finding_ids=("f_" + hashlib.sha1(rule_id.encode()).hexdigest()[:12],))
            f = _mk_finding(rule_id, "demo_asset", columns=["id", "user_id"])
            prompt = narrative.fix_prompt(ft, "cursor", "https://demo.example", [f], "issue")
            assert f"[{rule_id}]" in prompt
            assert "Acceptance test:" in prompt
            if rule.fix_id == "F-RLS-01":
                assert "enable row level security" in prompt


def test_rls_migration_requires_exact_single_owner_column() -> None:
    sql = fixes.rls_migration_sql("public.profiles", ["id", "email", "user_id"])
    assert sql is not None
    assert "alter table public.profiles enable row level security;" in sql
    assert "using (auth.uid() = user_id)" in sql

    assert fixes.rls_migration_sql("public.profiles", ["id", "email"]) is None
    assert fixes.rls_migration_sql("public.profiles", ["user_id", "owner_id"]) is None


def test_headers_template_patches_cjs_and_esm_configs() -> None:
    cjs = "module.exports = { reactStrictMode: true };\n"
    f_cjs = fixes.headers_template_files(cjs)
    assert "lib/security-headers.mjs" in f_cjs
    assert "next.config.js" in f_cjs and "async headers()" in f_cjs["next.config.js"]

    esm = "const nextConfig = { reactStrictMode: true };\nexport default nextConfig;\n"
    f_esm = fixes.headers_template_files(esm)
    assert "next.config.mjs" in f_esm and "async headers()" in f_esm["next.config.mjs"]

    unknown = "export default () => ({});"
    f_unk = fixes.headers_template_files(unknown)
    assert "lib/next-headers-snippet.mjs" in f_unk


def test_sec_template_never_rewrites_history_and_adds_gitignore() -> None:
    f = _mk_finding("SEC-001", "repo:.env.local", file=".env.local", line=1)
    ft = FixTarget("F-SEC-01@repo:.env.local", "F-SEC-01", "Secret", "repo:.env.local", (), (f.id,))
    bundle = fixes.build_pr_bundle(ft, [f], existing_gitignore="node_modules/\n")
    assert ".env.local" in bundle.files[".gitignore"]
    assert "node_modules/" in bundle.files[".gitignore"]
    assert "ROTATION_CHECKLIST.md" in bundle.files


def test_open_github_pr_mocked_transport() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path == "/repos/acme/app":
            return httpx.Response(200, json={"default_branch": "main"})
        if request.method == "GET" and request.url.path == "/repos/acme/app/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "abc123"}})
        if request.method == "POST" and request.url.path == "/repos/acme/app/git/refs":
            return httpx.Response(201, json={"ref": "refs/heads/branch"})
        if request.method == "GET" and "/contents/" in request.url.path:
            return httpx.Response(404)
        if request.method == "PUT" and "/contents/" in request.url.path:
            return httpx.Response(201, json={"content": {"sha": "def456"}})
        if request.method == "POST" and request.url.path == "/repos/acme/app/pulls":
            body = json.loads(request.content)
            return httpx.Response(201, json={"html_url": "https://github.com/acme/app/pull/42",
                                             "number": 42, "title": body["title"]})
        raise AssertionError(f"unexpected {request.method} {request.url}")

    f = _mk_finding("RLS-001", "public.orders", columns=["id", "owner_id", "total"])
    ft = FixTarget("F-RLS-01@public.orders", "F-RLS-01", "RLS", "public.orders", (), (f.id,))
    bundle = fixes.build_pr_bundle(ft, [f])
    res = fixes.open_github_pr("https://github.com/acme/app", bundle, "ghp_test",
                               transport=httpx.MockTransport(handler))
    assert res["pr_url"] == "https://github.com/acme/app/pull/42"
    assert ("POST", "/repos/acme/app/pulls") in seen


def test_affected_only_rescan_on_dry_run_sensor_source() -> None:
    cat = load_catalog()
    src = SensorSource.dry_run(cat)
    app = create_app(source=src)
    c = TestClient(app)
    tid = c.post("/targets", json={"base_url": "https://demo.example",
                                   "repo_url": "https://github.com/demo/app"}).json()["id"]
    c.post(f"/targets/{tid}/verify")
    aid = c.post("/audits", json={"target_id": tid}).json()["id"]
    initial_reqs = src.last_requests
    assert initial_reqs >= 8

    plan = c.get(f"/audits/{aid}/plan?hours=16").json()
    hdr = next(x for x in plan["cards"] + plan["later"] if x["fix_id"] == "F-HDR-01")
    r = c.post(f"/audits/{aid}/rescan", json={"fix_key": hdr["fix_key"]})
    assert r.status_code == 200
    # S5 headers sensor only uses 2 requests (GET + OPTIONS), much fewer than the full 10-request scan
    assert src.last_requests < initial_reqs and src.last_requests <= 4
    assert len(r.json()["delta"]["resolved"]) == 0
    # Findings from untouched sensors (e.g. RLS-001) remain open
    open_rules = {f["rule_id"] for f in c.get(f"/audits/{aid}/findings?state=open").json()}
    assert "RLS-001" in open_rules


@pytest.mark.parametrize("bad_url", ["https://gitlab.com/a/b", "https://github.com/onlyowner"])
def test_parse_github_repo_rejects_invalid(bad_url: str) -> None:
    with pytest.raises(ValueError):
        fixes.parse_github_repo(bad_url)
