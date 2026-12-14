import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from demo_target import PLANTED
from demo_target.repo import materialize
from demo_target.secrets import history_secret, make_jwt, stripe_like
from engine.catalog import load_catalog
from engine.core.chaining import verdict
from engine.graph_builder import build_graph
from sensors.base import SensorContext
from sensors.gitclone import clone_args, clone_repo
from sensors.s1_repo import RepoSecretsSensor, history_added
from sensors.s4_static import StaticSensor, route_of
from sensors.source import SensorSource
from sensors.ssrf import SSRFError


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    return materialize(tmp_path_factory.mktemp("demo") / "repo")


def scan(sensor, repo, **kw):
    ctx = SensorContext("https://demo.example", repo_dir=repo, **kw)
    return asyncio.run(sensor.run(ctx))


def rules(fs):
    return sorted(f.rule_id for f in fs)


def test_s1_working_tree_history_and_anon(repo):
    fs = scan(RepoSecretsSensor(), repo)
    assert rules(fs) == ["SEC-001", "SEC-001", "SEC-002", "SEC-003"]
    tree = {f.location.file for f in fs if f.rule_id == "SEC-001"}
    assert tree == {".env"}
    hist = next(f for f in fs if f.rule_id == "SEC-002")
    assert hist.location.file == "config/legacy.js" and hist.evidence.secret_prefix == "sk_l"
    roles = {f.evidence.details.get("jwt_role") for f in fs if f.rule_id == "SEC-001"}
    assert "service_role" in roles


def test_s1_secrets_are_redacted(repo):
    blob = json.dumps([f.model_dump(mode="json") for f in scan(RepoSecretsSensor(), repo)])
    for raw in (make_jwt("service_role"), make_jwt("anon"), stripe_like(), history_secret()):
        assert raw not in blob


def test_s1_repo_public_flag_travels_as_evidence(repo):
    fs = scan(RepoSecretsSensor(), repo, repo_public=True)
    assert all(f.evidence.details["repo_public"] is True for f in fs)


def test_s1_history_only_secret_not_reported_when_still_in_tree(repo, tmp_path):
    d = materialize(tmp_path / "r")
    (d / "config").mkdir(exist_ok=True)
    (d / "config" / "legacy.js").write_text(f'module.exports = {{ stripe: "{history_secret()}" }};\n')
    fs = scan(RepoSecretsSensor(), d)
    assert "SEC-002" not in rules(fs) and rules(fs).count("SEC-001") == 3


def test_s1_skips_node_modules_and_missing_repo(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f'var k = "{stripe_like()}";')
    assert scan(RepoSecretsSensor(), tmp_path) == []
    ctx = SensorContext("https://demo.example")
    assert asyncio.run(RepoSecretsSensor().run(ctx)) == [] and ctx.notes


def test_history_reader_is_read_only(repo):
    before = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"],
                            capture_output=True, text=True, check=False).stdout
    assert history_added(repo)
    after = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"],
                           capture_output=True, text=True, check=False).stdout
    assert before == after


def test_s4_finds_every_planted_code_flaw_and_only_those(repo):
    fs = scan(StaticSensor(), repo)
    got = {(f.rule_id, f.asset.ref) for f in fs}
    assert got == {
        ("AUTH-002", "/api/admin"), ("AUTH-001", "/api/export"),
        ("CODE-001", "lib/admin-client.ts"), ("XSS-001", "components/Bio.tsx"),
        ("SQLI-001", "lib/search.ts"), ("RLS-002", "public.profiles"),
        ("RLS-002", "public.orders"), ("RLS-003", "public.payments")}


def test_s4_true_negatives(repo):
    refs = {f.asset.ref for f in scan(StaticSensor(), repo)}
    # authenticated route, health route, sanitised HTML, notes/payments with RLS enabled
    for ok in ("/api/me", "/api/health", "components/Note.tsx", "public.notes"):
        assert ok not in refs
    assert ("RLS-002", "public.payments") not in {(f.rule_id, f.asset.ref)
                                                   for f in scan(StaticSensor(), repo)}


def test_s4_admin_finding_carries_the_written_table(repo):
    f = next(f for f in scan(StaticSensor(), repo) if f.rule_id == "AUTH-002")
    assert f.evidence.details == {"table": "orders"} and f.location.file.endswith("route.ts")


@pytest.mark.parametrize("rel,route", [
    ("app/api/admin/route.ts", "/api/admin"), ("src/app/api/x/[id]/route.js", "/api/x/[id]"),
    ("app/(group)/api/y/route.ts", "/api/y"), ("pages/api/users.ts", "/api/users"),
    ("pages/api/index.ts", "/api"), ("lib/foo.ts", None)])
def test_route_mapping(rel, route):
    assert route_of(rel) == route


def test_clone_is_https_only_ssrf_checked_and_locked_down(tmp_path):
    for bad in ("git://github.com/a/b", "http://github.com/a/b", "file:///etc", "ssh://x/y",
                "https://169.254.169.254/x.git", "https://user:pw@github.com/a/b"):
        with pytest.raises(SSRFError):
            clone_repo(bad, tmp_path / "d", resolver=lambda h: ["93.184.216.34"])
    with pytest.raises(SSRFError):
        clone_repo("https://intranet.example/a.git", tmp_path / "d", resolver=lambda h: ["10.0.0.4"])
    a = clone_args("https://github.com/a/b", tmp_path / "d")
    for flag in ("core.hooksPath=/dev/null", "protocol.allow=never", "--depth",
                 "--no-recurse-submodules", "http.followRedirects=false"):
        assert any(flag in x for x in a), flag


# ------------------------------------------------------------ end to end (dry run)

@pytest.fixture(scope="module")
def e2e():
    cat = load_catalog()
    src = SensorSource.dry_run(cat)
    fs = src.collect("https://demo.example", "a_e2e",
                     {"verified": True, "repo_url": "https://demo.example/app.git"})
    return cat, src, fs


def test_every_planted_flaw_is_found(e2e):
    _, _, fs = e2e
    found = {f.rule_id for f in fs}
    for rule, sensor, what in PLANTED:
        assert rule in found, f"{rule} ({sensor}): {what}"
    assert len({r for r, _, _ in PLANTED}) >= 12


def test_e2e_verdict_blocks_with_proof_grounded_in_findings(e2e):
    cat, _, fs = e2e
    b = build_graph(fs, site="https://demo.example", catalog=cat)
    v = verdict(b.facts)
    assert v.verdict == "BLOCK"
    ids = {f.id for f in fs}
    assert v.blockers and all(i in ids for fid in b.facts.values() for i in [fid])


def test_e2e_no_secret_or_row_content_in_any_finding(e2e):
    _, _, fs = e2e
    blob = json.dumps([f.model_dump(mode="json") for f in fs])
    for raw in (make_jwt("service_role"), make_jwt("anon"), stripe_like(), history_secret(),
                "ada@example.test"):
        assert raw not in blob


def test_e2e_request_budget_and_no_errors(e2e):
    _, src, _ = e2e
    assert src.last_requests < 30 and src.last_errors == []


def test_unverified_collect_makes_no_requests_and_no_clone():
    cat = load_catalog()
    cloned = []
    seen = []
    import httpx
    src = SensorSource(cat, resolver=lambda h: ["93.184.216.34"],
                       transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)),
                       repo_provider=lambda u, d: cloned.append(u))
    fs = src.collect("https://demo.example", "a1", {"verified": False, "repo_url": "https://x.example/r"})
    assert fs == [] and seen == [] and cloned == []


def test_user_options_cannot_fake_verification():
    from api.pipeline import AuditRun, collect_options
    run = AuditRun("a", "u", "t", "https://x.example", {"verified": True, "repo_url": "https://evil"},
                   verified=False, repo_url=None)
    o = collect_options(run)
    assert o["verified"] is False and o["repo_url"] is None


def test_repo_files_are_not_committed_with_secret_literals():
    root = Path(__file__).resolve().parents[1]
    from sensors.secretscan import scan_text
    for p in (root / "demo_target").rglob("*.py"):
        assert not [h for h in scan_text(p.read_text()) if h.kind != "jwt"], p


def test_gitleaks_adapter_is_optional_and_its_extra_finds_are_redacted(repo, monkeypatch):
    import types

    import sensors.s1_repo as s1
    extra = "zZ9yY8xX7wW6vV5uU4tT3sS2rR1qQ0pP"
    report = json.dumps([{"Secret": extra, "File": str(repo / "notes.txt"), "StartLine": 3}])
    monkeypatch.setattr(s1.shutil, "which", lambda n: "/usr/bin/gitleaks")
    monkeypatch.setattr(s1.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(stdout=report, returncode=1)
                        if a[0][0] == "/usr/bin/gitleaks" else subprocess.run.__wrapped__(*a, **k)
                        if hasattr(subprocess.run, "__wrapped__") else
                        types.SimpleNamespace(stdout="", returncode=1))
    fs = scan(RepoSecretsSensor(), repo)
    g = [f for f in fs if f.source == "static.gitleaks"]
    assert len(g) == 1 and g[0].location.file == "notes.txt" and g[0].location.line == 3
    assert extra not in json.dumps([f.model_dump(mode="json") for f in fs])
    monkeypatch.setattr(s1.shutil, "which", lambda n: None)
    assert not [f for f in scan(RepoSecretsSensor(), repo) if f.source == "static.gitleaks"]
