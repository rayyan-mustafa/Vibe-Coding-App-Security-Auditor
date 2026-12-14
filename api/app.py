"""FastAPI app (spec section 8) running on fixture data. Owner-scoped, rate-limited, in-memory
store (Postgres + RLS arrives in M3)."""
from __future__ import annotations

import json
import os
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from engine.planner import plan_fixes
from engine.catalog import Catalog, load_catalog
from engine.graph_builder import FixTarget, fix_cost
from engine.core.search import astar, bfs, dfs_all_paths, dijkstra, greedy, path_risk

from . import fixes, narrative, pipeline
from .pipeline import AuditRun, FindingSource, FixtureSource
from .settings import TTL_DAYS, Settings

SEV_LABEL = {1: "low", 2: "medium", 3: "high", 4: "critical"}
Tool = Literal["cursor", "lovable", "antigravity", "claude_code"]
ML_MODELS = ("linreg",)


# ---------------------------------------------------------------- request bodies


class TargetIn(BaseModel):
    base_url: str
    repo_url: str | None = None

    @field_validator("base_url", "repo_url")
    @classmethod
    def _url(cls, v: str | None) -> str | None:
        if v is None:
            return v
        p = urlsplit(v.strip())
        if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
            raise ValueError("must be an http(s) URL with a host and no credentials")
        return v.strip().rstrip("/")


class AuditIn(BaseModel):
    target_id: str
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("options")
    @classmethod
    def _opts(cls, v: dict) -> dict:
        h = v.get("hours", 4)
        if not isinstance(h, int | float) or isinstance(h, bool) or not 1 <= h <= 16:
            raise ValueError("options.hours must be between 1 and 16")
        return v


class FixIn(BaseModel):
    fix_key: str | None = None
    finding_id: str | None = None
    tool: Tool = "cursor"
    open_pr: bool = False
    polish: bool = False


class RescanIn(BaseModel):
    fix_key: str | None = None
    finding_id: str | None = None
    simulate_fix: bool = False   # fixture mode only: pretend the builder applied the fix


class TrainIn(BaseModel):
    model: Literal["linreg"]
    version: str = Field(default="v1", pattern=r"^v\d{1,3}$")
    seed: int = 42


# ---------------------------------------------------------------- state


@dataclass
class TargetRec:
    id: str
    owner_id: str
    base_url: str
    repo_url: str | None
    verify_token: str
    verified_at: str | None = None
    created_at: str = field(default_factory=pipeline.now_iso)
    consent: list[dict] = field(default_factory=list)   # who verified, when, how (spec section 10)


@dataclass
class State:
    settings: Settings
    catalog: Catalog
    source: FindingSource
    verifier: Callable[[TargetRec], dict]
    url_check: Callable[[str], None] | None = None
    pr_opener: Callable[[TargetRec, fixes.PrBundle], dict[str, str]] | None = None
    targets: dict[str, TargetRec] = field(default_factory=dict)
    audits: dict[str, AuditRun] = field(default_factory=dict)


def fixture_verifier(t: TargetRec) -> dict:
    """No network in fixture mode: always passes. M2 replaces it with the DNS/.well-known check."""
    return {"verified": True, "method": "fixture"}


def target_out(t: TargetRec) -> dict:
    return {"id": t.id, "base_url": t.base_url, "repo_url": t.repo_url,
            "verify_token": t.verify_token, "verified": t.verified_at is not None,
            "verified_at": t.verified_at, "created_at": t.created_at,
            "verification": {
                "dns_txt": {"name": t.base_url.split("//", 1)[-1].split("/")[0],
                            "value": f"launch-auditor-verify={t.verify_token}"},
                "well_known": f"/.well-known/launch-auditor-{t.verify_token}.txt"}}


def create_app(settings: Settings | None = None, source: FindingSource | None = None,
               verifier: Callable[[TargetRec], dict] | None = None,
               url_check: Callable[[str], None] | None = None,
               pr_opener: Callable[[TargetRec, fixes.PrBundle], dict[str, str]] | None = None) -> FastAPI:
    st = State(settings or Settings.from_env(), load_catalog(), source or FixtureSource(),
               verifier or fixture_verifier, url_check, pr_opener)
    app = FastAPI(title="Launch-Readiness Auditor API", version="0.1.0")
    origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()]
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                       allow_methods=["*"], allow_headers=["*"])
    app.state.st = st

    def user(request: Request) -> str:
        return request.headers.get("x-user-id") or "demo-user"

    def get_target(uid: str, tid: str) -> TargetRec:
        t = st.targets.get(tid)
        if t is None or t.owner_id != uid:
            raise HTTPException(404, "target not found")
        return t

    def get_run(uid: str, aid: str) -> AuditRun:
        r = st.audits.get(aid)
        if r is None or r.owner_id != uid:
            raise HTTPException(404, "audit not found")
        return r

    def ready(uid: str, aid: str) -> AuditRun:
        r = get_run(uid, aid)
        if r.status != "done" or r.build is None or r.verdict is None:
            raise HTTPException(409, f"audit is {r.status}")
        return r

    def open_findings(r: AuditRun, ids) -> list:
        return [f for f in r.findings if f.id in set(ids)]

    def card(r: AuditRun, t: FixTarget) -> dict:
        assert r.build is not None
        fs = open_findings(r, t.finding_ids)
        hours = fix_cost(f.hours_pred or 0.5 for f in fs)
        sev = max(f.severity_raw for f in fs)
        pred = max((f.severity_pred or "low" for f in fs),
                   key=lambda s: list(SEV_LABEL.values()).index(s))
        rec = r.fixes.get(t.key, {})
        return {"fix_key": t.key, "fix_id": t.fix_id, "title": t.title, "asset": t.asset_ref,
                "issue": narrative.issue_text(t, r.build, fs), "hours": hours,
                "minutes": narrative.minutes_badge(hours), "severity": SEV_LABEL[sev],
                "severity_pred": pred, "finding_ids": list(t.finding_ids),
                "rule_ids": sorted({f.rule_id for f in fs}),
                "has_pr": any(st.catalog.has_template_fix(f.rule_id) for f in fs),
                "state": "Verified fixed" if rec.get("verified") else "Open"}

    def resolve_key(r: AuditRun, key: str | None, fid: str | None) -> FixTarget:
        assert r.build is not None
        targets = r.build.fix_targets
        if key is None and fid is not None:
            key = next((k for k, t in targets.items() if fid in t.finding_ids), None)
        if key is None or key not in targets:
            raise HTTPException(404, "fix not found among open findings")
        return targets[key]

    # ------------------------------------------------------------ health / targets

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "mode": st.source.mode,
                "probes_enabled": st.settings.probes_enabled}

    @app.post("/targets", status_code=201)
    def create_target(body: TargetIn, uid: str = Depends(user)) -> dict:
        if st.url_check:   # SSRF guard: refuse private/loopback/metadata targets up front
            for u in (body.base_url, body.repo_url):
                if u:
                    try:
                        st.url_check(u)
                    except ValueError as e:
                        raise HTTPException(422, f"target URL refused: {e}") from None
        t = TargetRec(str(uuid.uuid4()), uid, body.base_url, body.repo_url,
                      secrets.token_urlsafe(24))
        st.targets[t.id] = t
        return target_out(t)

    @app.get("/targets")
    def list_targets(uid: str = Depends(user)) -> list[dict]:
        return [target_out(t) for t in st.targets.values() if t.owner_id == uid]

    @app.post("/targets/{tid}/verify")
    def verify_target(tid: str, uid: str = Depends(user)) -> dict:
        t = get_target(uid, tid)
        res = st.verifier(t)
        if not res.get("verified"):
            raise HTTPException(409, {"message": "ownership not verified", **res})
        t.verified_at = pipeline.now_iso()    # a successful re-check refreshes the 30-day clock
        t.consent.append({"at": t.verified_at, "owner_id": uid, "method": res.get("method")})
        return {**target_out(t), "method": res.get("method")}

    # ------------------------------------------------------------ audits

    def audit_out(r: AuditRun) -> dict:
        open_n = sum(1 for f in r.findings if f.state == "open")
        return {"id": r.id, "target_id": r.target_id, "status": r.status, "options": r.options,
                "readiness_score": r.score, "verdict": r.verdict.verdict if r.verdict else None,
                "started_at": r.started_at, "finished_at": r.finished_at,
                "counts": {"findings": len(r.findings), "open": open_n,
                           "fixed": len(r.findings) - open_n}, "errors": r.errors}

    @app.post("/audits", status_code=201)
    def create_audit(body: AuditIn, uid: str = Depends(user)) -> dict:
        t = get_target(uid, body.target_id)
        if not st.settings.probes_enabled:
            raise HTTPException(503, "probes are disabled (PROBES_ENABLED=false)")
        if t.verified_at is None:   # ownership gate: nothing runs for an unverified target
            raise HTTPException(409, "target ownership is not verified")
        age = st.settings.clock() - datetime.fromisoformat(t.verified_at).timestamp()
        if age > TTL_DAYS * 86400:  # spec section 10: re-checked every 30 days
            raise HTTPException(409, "ownership verification expired (30 days): verify again")
        run = AuditRun(str(uuid.uuid4()), uid, t.id, t.base_url, body.options,
                       verified=True, repo_url=t.repo_url)
        run.event("queued")
        st.audits[run.id] = run
        pipeline.execute(run, st.source, st.catalog, st.settings.models_dir)
        return audit_out(run)

    @app.get("/audits/{aid}")
    def get_audit(aid: str, uid: str = Depends(user)) -> dict:
        return audit_out(get_run(uid, aid))

    @app.get("/audits/{aid}/events")
    def audit_events(aid: str, uid: str = Depends(user)) -> StreamingResponse:
        r = get_run(uid, aid)

        def gen():
            for e in r.events:
                yield f"event: stage\ndata: {json.dumps(e)}\n\n"
            yield f"event: done\ndata: {json.dumps({'status': r.status})}\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/audits/{aid}/findings")
    def findings(aid: str, state: Literal["open", "verified_fixed", "all"] = "all",
                 uid: str = Depends(user)) -> list[dict]:
        r = ready(uid, aid)
        key_of = {i: k for k, t in (r.build.fix_targets.items() if r.build else [])
                  for i in t.finding_ids}
        out = []
        for f in r.findings:
            if state != "all" and f.state != state:
                continue
            d = f.model_dump(mode="json")
            d["fix_key"] = key_of.get(f.id)
            d["minutes"] = narrative.minutes_badge(f.hours_pred or 0.5)
            out.append(d)
        return sorted(out, key=lambda d: (-d["severity_raw"], d["id"]))

    @app.get("/audits/{aid}/graph")
    def graph(aid: str, uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        assert r.build is not None
        g = r.build.graph
        hops = g.hops_to_crown()
        return {"nodes": [{"id": n.id, "type": n.type, "props": n.props,
                           "crown_jewel": n.crown_jewel, "hops_to_crown": hops.get(n.id)}
                          for n in g.nodes.values()],
                "edges": [{"id": e.id, "src": e.src, "dst": e.dst, "kind": e.kind,
                           "effort": e.effort, "likelihood": e.likelihood,
                           "evidence": list(e.evidence), "fix_ids": list(e.fix_ids),
                           "patched": e.patched} for e in g.edges(include_patched=True)],
                "crown_jewels": g.crown_jewels()}

    def path_out(g, algo: str, res) -> dict:
        return {"algo": algo, "found": res.found, "nodes": res.nodes, "cost": res.cost
                if res.found else None, "expanded": res.expanded,
                "expansion_order": res.expansion_order,
                "edges": [{"id": e.id, "kind": e.kind, "effort": e.effort,
                           "likelihood": e.likelihood} for e in res.path],
                "risk": path_risk(g, res.path), "sentence": narrative.path_sentence(res.nodes)}

    @app.get("/audits/{aid}/paths")
    def paths(aid: str, algo: Literal["astar", "bfs", "dfs", "greedy", "dijkstra", "all"] = "astar",
              uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        assert r.build is not None
        g = r.build.graph
        fns = {"astar": astar, "bfs": bfs, "greedy": greedy, "dijkstra": dijkstra}
        if algo == "all":
            return {"algos": {a: path_out(g, a, f(g)) for a, f in fns.items()}}
        if algo == "dfs":
            ps = dfs_all_paths(g)
            return {"algo": "dfs", "count": len(ps), "paths": [{
                "nodes": [p[0].src] + [e.dst for e in p], "risk": path_risk(g, p),
                "sentence": narrative.path_sentence([p[0].src] + [e.dst for e in p])}
                for p in ps[:50]]}
        return path_out(g, algo, fns[algo](g))

    def plan_dict(p) -> dict:
        return {"algorithm": p.algorithm, "steps": [f.id for f in p.steps],
                "baseline_risk": round(p.baseline_risk, 6),
                "residual_risk": round(p.residual_risk, 6), "hours_used": p.hours_used,
                "nodes_visited": p.nodes_visited}

    @app.get("/audits/{aid}/plan")
    def plan(aid: str, hours: float = Query(4.0, ge=1, le=16), compare: bool = False,
             uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        assert r.build is not None
        ck = (hours, compare)
        if ck not in r.plans:
            fixes = pipeline.fixes_for(r)
            ab = plan_fixes(r.build.graph, fixes, hours)
            res: dict = {"budget_hours": hours, **plan_dict(ab)}

            r.plans[ck] = res
        res = dict(r.plans[ck])
        targets = r.build.fix_targets
        chosen = [k for k in res["steps"] if k in targets]
        res["cards"] = [{"rank": i, **card(r, targets[k])} for i, k in enumerate(chosen, 1)]
        later = [targets[k] for k in targets if k not in chosen]
        later_cards = sorted((card(r, t) for t in later),
                             key=lambda c: (-["low", "medium", "high", "critical"]
                                            .index(c["severity"]), c["hours"], c["fix_key"]))
        res["later"] = later_cards
        res["verified"] = [{"fix_key": k, "state": "Verified fixed", "delta": v.get("delta")}
                           for k, v in r.fixes.items() if v.get("verified")]
        return res

    @app.get("/audits/{aid}/verdict")
    def get_verdict(aid: str, uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        assert r.verdict is not None
        v = r.verdict
        return {"verdict": v.verdict, "readiness_score": r.score,
                "blockers": [list(b) for b in v.blockers],
                "warnings": [list(w) for w in v.warnings],
                "proofs": [p.to_dict() for p in v.proofs]}

    @app.get("/audits/{aid}/clusters")
    def clusters(aid: str, uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        assert r.build is not None
        fs = [f for f in r.findings if f.state == "open"]
        info = pipeline.cluster_info(fs)
        groups: dict[int, list] = {}
        for f, c in zip(fs, info["labels"], strict=True):
            groups.setdefault(c, []).append(f)
        return {"k": info["k"], "elbow_k": info["elbow_k"], "best_k": info["best_k"],
                "inertia": {str(k): v for k, v in info["inertia"].items()},
                "silhouette": {str(k): v for k, v in info["silhouette"].items()},
                "clusters": [{"cluster": c, "finding_ids": sorted(f.id for f in g),
                              "hours": round(sum(f.hours_pred or 0 for f in g), 3)}
                             for c, g in sorted(groups.items())]}

    @app.post("/audits/{aid}/fixes")
    def create_fix(aid: str, body: FixIn, uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        t = resolve_key(r, body.fix_key, body.finding_id)
        c = card(r, t)
        fs = open_findings(r, t.finding_ids)
        prompt = narrative.fix_prompt(t, body.tool, r.base_url, fs, c["issue"])
        if body.open_pr:
            if not c["has_pr"]:
                raise HTTPException(422, "no deterministic PR template for this fix; use the prompt")
            try:
                bundle = fixes.build_pr_bundle(t, fs)
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
            target_rec = st.targets[r.target_id]
            token = os.getenv("GITHUB_TOKEN", "")
            if st.pr_opener is not None:
                pr_res = st.pr_opener(target_rec, bundle)
            elif token and target_rec.repo_url:
                pr_res = fixes.open_github_pr(target_rec.repo_url, bundle, token)
            elif st.source.mode == "fixture":
                pr_res = {"pr_url": f"https://github.com/demo/target/pull/{len(r.fixes) + 1}",
                          "branch": bundle.branch}
            else:
                raise HTTPException(
                    503, "GITHUB_TOKEN and repo_url are required to open a live pull request")
            rec = r.fixes.setdefault(t.key, {"verified": False, "delta": None})
            rec.update(kind="pr", status="pr_opened", pr_url=pr_res["pr_url"],
                       branch=pr_res.get("branch", bundle.branch),
                       files=sorted(bundle.files.keys()))
            return {"fix_key": t.key, "tool": body.tool, "prompt": prompt, "has_pr": c["has_pr"],
                    "pr_url": rec["pr_url"], "branch": rec["branch"], "files": rec["files"],
                    "status": rec["status"]}
        r.fixes.setdefault(t.key, {"kind": "prompt", "status": "prompt_ready",
                                   "verified": False, "delta": None, "pr_url": None})
        return {"fix_key": t.key, "tool": body.tool, "prompt": prompt, "has_pr": c["has_pr"],
                "pr_url": None, "status": r.fixes[t.key]["status"]}

    @app.post("/audits/{aid}/rescan")
    def rescan(aid: str, body: RescanIn, uid: str = Depends(user)) -> dict:
        r = ready(uid, aid)
        t = resolve_key(r, body.fix_key, body.finding_id)
        if body.simulate_fix:
            if st.source.mode != "fixture" or not isinstance(st.source, FixtureSource):
                raise HTTPException(400, "simulate_fix is only available in fixture mode")
            st.source.apply_fix(t.finding_ids)
        delta = pipeline.rescan(r, st.source, st.catalog, st.settings.models_dir,
                                list(t.finding_ids))
        rec = r.fixes.setdefault(t.key, {"kind": "prompt", "status": "prompt_ready",
                                         "pr_url": None})
        rec.update(verified=delta["verified"], delta=delta,
                   status="verified" if delta["verified"] else "still_open")
        return {"fix_key": t.key, "state": "Verified fixed" if delta["verified"] else "Open",
                "readiness_score": r.score, "verdict": r.verdict.verdict if r.verdict else None,
                "delta": delta}

    # ------------------------------------------------------------ ML

    @app.post("/ml/train")
    def ml_train(body: TrainIn, uid: str = Depends(user)) -> dict:
        if not st.settings.ml_train_enabled:
            raise HTTPException(403, "training is disabled on this deployment")
        from engine.core import linreg
        d, m = st.settings.data_dir, st.settings.models_dir
        out = lambda n: m / n / body.version
        fns = {"linreg": lambda: linreg.train_hours(d / "hours.csv", out("linreg"), body.seed)}
        return {"model": body.model, "version": body.version, "metrics": fns[body.model]()}

    @app.get("/ml/models")
    def ml_models(uid: str = Depends(user)) -> list[dict]:
        out = []
        for meta in sorted(Path(st.settings.models_dir).glob("*/*/meta.json")):
            j = json.loads(meta.read_text())
            out.append({"name": meta.parent.parent.name, "version": meta.parent.name,
                        "metrics": j.get("metrics"), "data": j.get("data"),
                        "n_features": len(j.get("features", [])) or None,
                        "rules": j.get("rules")})
        return out

    return app


