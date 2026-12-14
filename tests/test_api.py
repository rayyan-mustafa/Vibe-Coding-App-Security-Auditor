import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from api.pipeline import FixtureSource
from api.settings import Settings

SPEC_ROUTES = {
    ("POST", "/targets"), ("POST", "/targets/{tid}/verify"), ("POST", "/audits"),
    ("GET", "/audits/{aid}"), ("GET", "/audits/{aid}/events"), ("GET", "/audits/{aid}/findings"),
    ("GET", "/audits/{aid}/graph"), ("GET", "/audits/{aid}/clusters"),
    ("POST", "/ml/train"), ("GET", "/ml/models"),
    ("GET", "/health"), ("GET", "/audits/{aid}/plan"), ("GET", "/audits/{aid}/paths"),
    ("GET", "/audits/{aid}/verdict"), ("POST", "/audits/{aid}/fixes"),
    ("POST", "/audits/{aid}/rescan"),
}
JARGON = ("node", "edge", "a*", "proof tree", "bfs", "dfs", "minimax", "alpha", "heuristic",
          "regression", "graph")


@pytest.fixture
def mk(tmp_path):
    def make(**kw):
        s = Settings(**kw)
        app = create_app(s, FixtureSource())
        return TestClient(app)
    return make


@pytest.fixture
def c(mk):
    return mk()


def audit(c, user="u1", opts=None):
    h = {"x-user-id": user}
    t = c.post("/targets", json={"base_url": "https://demo.example"}, headers=h).json()
    assert c.post(f"/targets/{t['id']}/verify", headers=h).status_code == 200
    r = c.post("/audits", json={"target_id": t["id"], "options": opts or {}}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()["id"], h


def test_every_spec_endpoint_is_routed(c):
    have = {(m, p) for p, ops in c.get("/openapi.json").json()["paths"].items() for m in
            (o.upper() for o in ops)}
    assert SPEC_ROUTES <= have


def test_health(c):
    assert c.get("/health").json() == {"status": "ok", "mode": "fixture", "probes_enabled": True}


def test_target_lifecycle_and_validation(c):
    h = {"x-user-id": "u1"}
    for bad in ("ftp://x.com", "https://user:pw@x.com", "not a url", "https://"):
        assert c.post("/targets", json={"base_url": bad}, headers=h).status_code == 422, bad
    t = c.post("/targets", json={"base_url": "https://Demo.example/"}, headers=h).json()
    assert t["verified"] is False and len(t["verify_token"]) >= 24
    assert t["verification"]["dns_txt"]["value"] == f"launch-auditor-verify={t['verify_token']}"
    assert t["verification"]["well_known"].endswith(f"{t['verify_token']}.txt")
    assert c.get("/targets", headers=h).json()[0]["id"] == t["id"]
    assert c.get("/targets", headers={"x-user-id": "u2"}).json() == []
    assert c.post(f"/targets/{t['id']}/verify", headers={"x-user-id": "u2"}).status_code == 404


def test_unverified_target_cannot_be_audited(c):
    h = {"x-user-id": "u1"}
    t = c.post("/targets", json={"base_url": "https://demo.example"}, headers=h).json()
    r = c.post("/audits", json={"target_id": t["id"]}, headers=h)
    assert r.status_code == 409 and "not verified" in r.json()["detail"]


def test_failed_verification_is_409():
    app = create_app(Settings(), FixtureSource(), verifier=lambda t: {"verified": False})
    c = TestClient(app)
    t = c.post("/targets", json={"base_url": "https://x.example"}).json()
    assert c.post(f"/targets/{t['id']}/verify").status_code == 409


def test_probes_kill_switch(mk):
    c = mk(probes_enabled=False)
    h = {"x-user-id": "u1"}
    t = c.post("/targets", json={"base_url": "https://demo.example"}, headers=h).json()
    c.post(f"/targets/{t['id']}/verify", headers=h)
    assert c.post("/audits", json={"target_id": t["id"]}, headers=h).status_code == 503


def test_audit_summary_and_options_validation(c):
    aid, h = audit(c)
    a = c.get(f"/audits/{aid}", headers=h).json()
    assert a["status"] == "done" and a["verdict"] == "BLOCK" and 0 <= a["readiness_score"] <= 59
    assert a["counts"]["open"] == a["counts"]["findings"] > 0
    t = c.get("/targets", headers=h).json()[0]["id"]
    for bad in (0, 17, "4", True):
        r = c.post("/audits", json={"target_id": t, "options": {"hours": bad}}, headers=h)
        assert r.status_code == 422, bad


def test_owner_isolation_everywhere(c):
    aid, _ = audit(c, "u1")
    other = {"x-user-id": "u2"}
    for path in ("", "/events", "/findings", "/graph", "/clusters", "/paths", "/plan",
                 "/verdict"):
        assert c.get(f"/audits/{aid}{path}", headers=other).status_code == 404, path
    for path in ("/fixes", "/rescan"):
        assert c.post(f"/audits/{aid}{path}", json={}, headers=other).status_code == 404, path


def test_events_sse(c):
    aid, h = audit(c)
    r = c.get(f"/audits/{aid}/events", headers=h)
    assert r.headers["content-type"].startswith("text/event-stream")
    stages = [json.loads(line[6:])["stage"] for line in r.text.splitlines()
              if line.startswith("data: ") and "stage" in line]
    assert stages[:3] == ["queued", "started", "sensors"] and "verdict" in stages
    assert "event: done" in r.text


def test_findings_contract(c):
    aid, h = audit(c)
    fs = c.get(f"/audits/{aid}/findings", headers=h).json()
    assert fs == sorted(fs, key=lambda d: (-d["severity_raw"], d["id"]))
    for f in fs:
        assert f["id"].startswith("f_") and f["evidence"]["redacted"] is True
        assert f["severity_pred"] in {"low", "medium", "high", "critical"}
        assert f["hours_pred"] > 0 and isinstance(f["cluster"], int)
        assert f["minutes"].startswith("~")
        assert "secret_sha256" not in json.dumps(f) or f["evidence"]["secret_sha256"] is None \
            or len(f["evidence"]["secret_prefix"]) <= 4
    assert any(f["fix_key"] for f in fs)
    assert c.get(f"/audits/{aid}/findings?state=verified_fixed", headers=h).json() == []


def test_graph_and_paths(c):
    aid, h = audit(c)
    g = c.get(f"/audits/{aid}/graph", headers=h).json()
    ids = {n["id"] for n in g["nodes"]}
    assert "internet" in ids and g["crown_jewels"]
    assert all(e["src"] in ids and e["dst"] in ids for e in g["edges"])
    allp = c.get(f"/audits/{aid}/paths?algo=all", headers=h).json()["algos"]
    assert allp["astar"]["cost"] == allp["dijkstra"]["cost"]
    assert allp["bfs"]["found"] and allp["astar"]["nodes"][0] == "internet"
    assert allp["astar"]["expanded"] <= allp["dijkstra"]["expanded"]
    d = c.get(f"/audits/{aid}/paths?algo=dfs", headers=h).json()
    assert d["count"] >= 1 and d["paths"][0]["risk"] >= d["paths"][-1]["risk"]
    assert c.get(f"/audits/{aid}/paths?algo=nope", headers=h).status_code == 422


def test_plan_cards_budget_and_jargon(c):
    aid, h = audit(c)
    p = c.get(f"/audits/{aid}/plan?hours=4&compare=true", headers=h).json()
    assert p["budget_hours"] == 4 and p["hours_used"] <= 4 + 1e-9
    assert p["residual_risk"] <= p["baseline_risk"]
    assert [x["rank"] for x in p["cards"]] == list(range(1, len(p["cards"]) + 1))
    assert sum(x["hours"] for x in p["cards"]) <= 4 + 1e-6
    chosen = {x["fix_key"] for x in p["cards"]}
    assert chosen.isdisjoint({x["fix_key"] for x in p["later"]})
    for x in p["cards"] + p["later"]:
        assert x["state"] == "Open" and x["minutes"].startswith("~")
        low = x["issue"].lower()
        assert not any(j in low.split() for j in JARGON), x["issue"]
    assert c.get(f"/audits/{aid}/plan?hours=0", headers=h).status_code == 422
    assert c.get(f"/audits/{aid}/plan?hours=17", headers=h).status_code == 422


def test_small_budget_defers_expensive_fixes(c):
    aid, h = audit(c)
    small = c.get(f"/audits/{aid}/plan?hours=1", headers=h).json()
    big = c.get(f"/audits/{aid}/plan?hours=16", headers=h).json()
    assert len(small["cards"]) <= len(big["cards"])
    assert len(small["cards"]) + len(small["later"]) == len(big["cards"]) + len(big["later"])


def test_verdict_has_proofs_grounded_in_findings(c):
    aid, h = audit(c)
    v = c.get(f"/audits/{aid}/verdict", headers=h).json()
    fids = {f["id"] for f in c.get(f"/audits/{aid}/findings", headers=h).json()}
    assert v["verdict"] == "BLOCK" and v["blockers"] and v["proofs"]

    def leaves(p):
        return [p] if not p["children"] else [x for k in p["children"] for x in leaves(k)]
    for p in v["proofs"]:
        assert all(leaf["finding_id"] in fids for leaf in leaves(p))


def test_clusters(c):
    aid, h = audit(c)
    r = c.get(f"/audits/{aid}/clusters", headers=h).json()
    fids = {f["id"] for f in c.get(f"/audits/{aid}/findings", headers=h).json()}
    got = [i for cl in r["clusters"] for i in cl["finding_ids"]]
    assert sorted(got) == sorted(fids) and r["k"] == len(r["clusters"])


def test_fix_prompt_per_tool_and_pr_rules(c):
    aid, h = audit(c)
    plan = c.get(f"/audits/{aid}/plan?hours=16", headers=h).json()
    rls = next(x for x in plan["cards"] + plan["later"] if x["fix_id"] == "F-RLS-01")
    r = c.post(f"/audits/{aid}/fixes", json={"fix_key": rls["fix_key"], "tool": "claude_code"},
               headers=h).json()
    assert "Claude Code" in r["prompt"] and "Acceptance test: curl" in r["prompt"]
    assert "/rest/v1/" in r["prompt"] and r["pr_url"] is None
    r2 = c.post(f"/audits/{aid}/fixes", json={"finding_id": rls["finding_ids"][0],
                                              "tool": "cursor"}, headers=h).json()
    assert r2["fix_key"] == rls["fix_key"] and "Cursor" in r2["prompt"]
    # profiles has no owner column (id, email, phone) -> 422 prompt-only; headers opens PR
    assert c.post(f"/audits/{aid}/fixes", json={"fix_key": rls["fix_key"], "open_pr": True},
                  headers=h).status_code == 422
    hdr = next(x for x in plan["cards"] + plan["later"] if x["fix_id"] == "F-HDR-01")
    pr = c.post(f"/audits/{aid}/fixes", json={"fix_key": hdr["fix_key"], "open_pr": True},
                headers=h)
    assert pr.status_code == 200 and pr.json()["status"] == "pr_opened" and pr.json()["pr_url"]
    auth = next(x for x in plan["cards"] + plan["later"] if x["fix_id"] == "F-AUTH-01")
    assert auth["has_pr"] is False
    assert c.post(f"/audits/{aid}/fixes", json={"fix_key": auth["fix_key"], "open_pr": True},
                  headers=h).status_code == 422
    assert c.post(f"/audits/{aid}/fixes", json={"fix_key": "F-X@y"}, headers=h).status_code == 404
    assert c.post(f"/audits/{aid}/fixes", json={"fix_key": rls["fix_key"], "tool": "vim"},
                  headers=h).status_code == 422


def test_retest_loop_verifies_and_removes_the_path(c):
    aid, h = audit(c)
    before = c.get(f"/audits/{aid}/paths", headers=h).json()
    plan = c.get(f"/audits/{aid}/plan?hours=16", headers=h).json()
    card = next(x for x in plan["cards"] if x["fix_id"] == "F-RLS-01")
    r = c.post(f"/audits/{aid}/rescan", json={"fix_key": card["fix_key"]}, headers=h).json()
    assert r["state"] == "Open" and r["delta"]["verified"] is False      # nothing changed yet
    r = c.post(f"/audits/{aid}/rescan", json={"fix_key": card["fix_key"], "simulate_fix": True},
               headers=h).json()
    d = r["delta"]
    assert r["state"] == "Verified fixed" and d["verified"] and not d["new_critical"]
    assert set(d["resolved"]) == set(card["finding_ids"])
    assert d["cheapest_path_before"] == before["nodes"]
    after = c.get(f"/audits/{aid}/plan?hours=16", headers=h).json()
    assert card["fix_key"] not in {x["fix_key"] for x in after["cards"] + after["later"]}
    assert after["verified"][0]["fix_key"] == card["fix_key"]
    fixed = c.get(f"/audits/{aid}/findings?state=verified_fixed", headers=h).json()
    assert {f["id"] for f in fixed} == set(card["finding_ids"])
    assert c.get(f"/audits/{aid}", headers=h).json()["counts"]["fixed"] == len(fixed)


def test_fixing_everything_reaches_warn_then_pass(c):
    aid, h = audit(c)
    seen = set()
    for _ in range(20):
        p = c.get(f"/audits/{aid}/plan?hours=16", headers=h).json()
        todo = [x for x in p["cards"] + p["later"] if x["fix_key"] not in seen]
        if not todo:
            break
        seen.add(todo[0]["fix_key"])
        r = c.post(f"/audits/{aid}/rescan", json={"fix_key": todo[0]["fix_key"],
                                                  "simulate_fix": True}, headers=h).json()
        assert r["delta"]["verified"]
    assert c.get(f"/audits/{aid}/verdict", headers=h).json()["verdict"] == "PASS"
    assert c.get(f"/audits/{aid}", headers=h).json()["readiness_score"] == 100


def test_simulate_fix_refused_outside_fixture_mode():
    class Real(FixtureSource):
        mode = "live"
    c = TestClient(create_app(Settings(), Real()))
    t = c.post("/targets", json={"base_url": "https://demo.example"}).json()
    c.post(f"/targets/{t['id']}/verify")
    aid = c.post("/audits", json={"target_id": t["id"]}).json()["id"]
    k = c.get(f"/audits/{aid}/plan?hours=16").json()["cards"][0]["fix_key"]
    assert c.post(f"/audits/{aid}/rescan", json={"fix_key": k, "simulate_fix": True}
                  ).status_code == 400


def test_new_critical_blocks_verification():
    from engine.catalog import load_catalog
    from engine.models import Asset, Evidence, Location, RawFinding, normalize
    src = FixtureSource()
    c = TestClient(create_app(Settings(), src))
    t = c.post("/targets", json={"base_url": "https://demo.example"}).json()
    c.post(f"/targets/{t['id']}/verify")
    aid = c.post("/audits", json={"target_id": t["id"]}).json()["id"]
    crit = normalize([RawFinding(
        source="t", rule_id="RLS-003", title="new writable table",
        asset=Asset(type="db_table", ref="public.payments2"),
        location=Location(url="https://demo.example/rest/v1/payments2"),
        evidence=Evidence(columns=["card_number"], confirmed=True), confidence=0.95)],
        "x", load_catalog().rules)
    assert crit[0].severity_raw == 4
    src.extra = crit
    k = c.get(f"/audits/{aid}/plan?hours=16").json()["cards"][0]["fix_key"]
    r = c.post(f"/audits/{aid}/rescan", json={"fix_key": k, "simulate_fix": True}).json()
    assert r["delta"]["new_critical"] and r["delta"]["verified"] is False
    assert r["state"] == "Open"


def test_ml_models_listing_and_training(tmp_path):
    import shutil

    from api.settings import ROOT
    models = tmp_path / "models"
    shutil.copytree(ROOT / "models", models)
    c = TestClient(create_app(Settings(models_dir=models), FixtureSource()))
    ms = c.get("/ml/models").json()
    assert {m["name"] for m in ms} >= {"linreg"}
    r = c.post("/ml/train", json={"model": "linreg", "version": "v2"}).json()
    assert r["metrics"]["r2_test"] >= 0.7
    assert (models / "linreg" / "v2" / "weights.npz").exists()
    assert c.post("/ml/train", json={"model": "linreg", "version": "../x"}).status_code == 422
    assert c.post("/ml/train", json={"model": "svm"}).status_code == 422


def test_training_disabled_flag():
    c = TestClient(create_app(Settings(ml_train_enabled=False), FixtureSource()))
    assert c.post("/ml/train", json={"model": "linreg"}).status_code == 403


def _jwt(claims, secret, alg="HS256"):
    def b(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    h, p = b({"alg": alg, "typ": "JWT"}), b(claims)
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def test_empty_audit_is_a_pass():
    src = FixtureSource(lambda audit_id: [])
    c = TestClient(create_app(Settings(), src))
    t = c.post("/targets", json={"base_url": "https://clean.example"}).json()
    c.post(f"/targets/{t['id']}/verify")
    aid = c.post("/audits", json={"target_id": t["id"]}).json()["id"]
    assert c.get(f"/audits/{aid}").json()["verdict"] == "PASS"
    assert c.get(f"/audits/{aid}/findings").json() == []
    p = c.get(f"/audits/{aid}/plan").json()
    assert p["cards"] == [] and p["later"] == []
    assert c.get(f"/audits/{aid}/paths").json()["found"] is False
    assert c.get(f"/audits/{aid}/clusters").json()["clusters"] == []


def test_failed_source_marks_audit_failed():
    class Boom(FixtureSource):
        def collect(self, *a, **k):
            raise RuntimeError("sensor exploded")
    c = TestClient(create_app(Settings(), Boom()))
    t = c.post("/targets", json={"base_url": "https://demo.example"}).json()
    c.post(f"/targets/{t['id']}/verify")
    a = c.post("/audits", json={"target_id": t["id"]}).json()
    assert a["status"] == "failed" and "sensor exploded" in a["errors"][0]
    assert c.get(f"/audits/{a['id']}/findings").status_code == 409


# ---------------------------------------------------------------- M2: SSRF + ownership wiring

def test_target_url_check_refuses_ssrf_targets():
    from sensors.ssrf import validate_url
    res = {"ok.example": ["93.184.216.34"], "int.example": ["10.1.1.1"]}
    app = create_app(Settings(), FixtureSource(),
                     url_check=lambda u: validate_url(u, lambda h: res[h]))
    c = TestClient(app)
    assert c.post("/targets", json={"base_url": "https://ok.example"}).status_code == 201
    for u in ("https://int.example", "http://169.254.169.254", "http://127.0.0.1:8080",
              "http://[::1]", "http://2130706433"):
        r = c.post("/targets", json={"base_url": u})
        assert r.status_code == 422 and "refused" in r.json()["detail"], u
    assert c.post("/targets", json={"base_url": "https://ok.example",
                                    "repo_url": "https://int.example/r.git"}).status_code == 422


def test_consent_logged_and_verification_expires_after_30_days():
    now = [1_800_000_000.0]
    s = Settings(clock=lambda: now[0])
    app = create_app(s, FixtureSource())
    c = TestClient(app)
    h = {"x-user-id": "u1"}
    t = c.post("/targets", json={"base_url": "https://demo.example"}, headers=h).json()
    from datetime import UTC, datetime

    import api.pipeline as pl
    pl.now_iso = lambda: datetime.fromtimestamp(now[0], UTC).isoformat(timespec="seconds")
    try:
        assert c.post(f"/targets/{t['id']}/verify", headers=h).status_code == 200
        rec = app.state.st.targets[t["id"]]
        assert rec.consent and rec.consent[0]["owner_id"] == "u1"
        now[0] += 29 * 86400
        assert c.post("/audits", json={"target_id": t["id"]}, headers=h).status_code == 201
        now[0] += 2 * 86400
        r = c.post("/audits", json={"target_id": t["id"]}, headers=h)
        assert r.status_code == 409 and "expired" in r.json()["detail"]
        assert c.post(f"/targets/{t['id']}/verify", headers=h).status_code == 200  # re-verify
        assert c.post("/audits", json={"target_id": t["id"]}, headers=h).status_code == 201
    finally:
        import importlib
        importlib.reload(pl)


# ---------------------------------------------------------------- M2: sensors behind the API

def _dry_client():
    from api.live import build_live_app
    return TestClient(build_live_app(Settings(), mode="dry_run"))


def test_dry_run_sensors_end_to_end_through_the_api():
    c = _dry_client()
    h = {"x-user-id": "u1"}
    t = c.post("/targets", json={"base_url": "https://demo.example",
                                 "repo_url": "https://demo.example/app.git"}, headers=h).json()
    assert c.post(f"/targets/{t['id']}/verify", headers=h).status_code == 200
    a = c.post("/audits", json={"target_id": t["id"]}, headers=h)
    assert a.status_code == 201, a.text
    a = a.json()
    assert a["verdict"] == "BLOCK" and a["errors"] == []
    fs = c.get(f"/audits/{a['id']}/findings", headers=h).json()
    rules = {f["rule_id"] for f in fs}
    assert {"BUN-001", "RLS-001", "SEC-001", "SEC-002", "AUTH-002", "HDR-001", "CORS-001"} <= rules
    plan = c.get(f"/audits/{a['id']}/plan?hours=4", headers=h).json()
    assert plan["cards"] and all(k in plan["cards"][0] for k in ("issue", "minutes"))


def test_dry_run_refuses_ssrf_targets_at_registration():
    c = _dry_client()
    for u in ("http://169.254.169.254", "http://localhost:3000", "https://other.example"):
        assert c.post("/targets", json={"base_url": u}).status_code == 422, u


def test_unverified_target_never_reaches_a_sensor():
    import httpx

    from engine.catalog import load_catalog
    from sensors.source import SensorSource
    seen = []
    src = SensorSource(load_catalog(), resolver=lambda h: ["93.184.216.34"],
                       transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)))
    c = TestClient(create_app(Settings(), src, verifier=lambda t: {"verified": False}))
    t = c.post("/targets", json={"base_url": "https://app.example"}).json()
    assert c.post(f"/targets/{t['id']}/verify").status_code == 409
    assert c.post("/audits", json={"target_id": t["id"]}).status_code == 409
    assert seen == []
