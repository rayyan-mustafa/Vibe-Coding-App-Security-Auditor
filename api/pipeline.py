"""Audit pipeline on fixture data: source -> normalize -> enrich (ML) -> graph -> reasoning.

`FindingSource` is the seam M2 fills with real sensors; `FixtureSource` replays the demo target.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import numpy as np

from engine.catalog import Catalog
from engine.core.chaining import Verdict, verdict
from engine.graph_builder import Build, build_graph, to_fixes
from engine.core.kmeans import choose_k
from engine.core.linreg import predict_hours
from engine.models import Finding
from engine.scenario import demo_findings
from engine.core.search import astar


class FindingSource(Protocol):
    mode: str

    def collect(self, base_url: str, audit_id: str, options: dict) -> list[Finding]: ...


class FixtureSource:
    """Replays the demo target. `apply_fix` simulates the builder having fixed findings, so a
    rescan sees them gone (dry-run only; real sources never expose it)."""
    mode = "fixture"

    def __init__(self, make: Callable[[str], list[Finding]] = demo_findings) -> None:
        self._make = make
        self.fixed: set[str] = set()
        self.extra: list[Finding] = []

    def collect(self, base_url: str, audit_id: str, options: dict) -> list[Finding]:
        out = [f.model_copy(update={"audit_id": audit_id}) for f in self._make(audit_id)
               if f.id not in self.fixed]
        return out + [f.model_copy(update={"audit_id": audit_id}) for f in self.extra]

    def apply_fix(self, finding_ids: tuple[str, ...] | list[str]) -> None:
        self.fixed |= set(finding_ids)


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class AuditRun:
    id: str
    owner_id: str
    target_id: str
    base_url: str
    options: dict
    status: str = "queued"
    findings: list[Finding] = field(default_factory=list)
    build: Build | None = None
    verdict: Verdict | None = None
    score: int | None = None
    events: list[dict] = field(default_factory=list)
    fixes: dict[str, dict] = field(default_factory=dict)
    plans: dict[tuple, dict] = field(default_factory=dict)
    started_at: str | None = None
    finished_at: str | None = None
    errors: list[str] = field(default_factory=list)
    verified: bool = False           # ownership gate passed when the audit was created
    repo_url: str | None = None

    def event(self, stage: str, **detail) -> None:
        self.events.append({"seq": len(self.events), "stage": stage, "at": now_iso(), **detail})


def collect_options(run: AuditRun) -> dict:
    """What a source may see: the user's options, overridden by facts the API established
    (a user cannot claim `verified` or point `repo_url` somewhere else through `options`)."""
    return {**run.options, "verified": run.verified, "repo_url": run.repo_url}


def readiness_score(v: Verdict) -> int:
    """100 minus 20 per blocker and 5 per warning; a BLOCK verdict caps at 59, WARN at 89."""
    s = 100 - 20 * len(v.blockers) - 5 * len(v.warnings)
    cap = 59 if v.verdict == "BLOCK" else 89 if v.verdict == "WARN" else 100
    return max(0, min(s, cap))


def enrich(findings: list[Finding], catalog: Catalog, models_dir: Path) -> list[Finding]:
    """Attach predicted severity, fix hours and a k-means fix-sprint cluster."""
    if not findings:
        return []
    rows = [f.ml_row(catalog.has_template_fix(f.rule_id)) for f in findings]
    hours = np.clip(predict_hours(rows, models_dir / "linreg" / "v1"), 0.1, 16.0)
    sev_map = {1: "low", 2: "medium", 3: "high", 4: "critical"}
    sev = [sev_map.get(f.severity_raw, "medium") for f in findings]
    out = [f.model_copy(update={"hours_pred": round(float(h), 3), "severity_pred": str(s)})
           for f, h, s in zip(findings, hours, sev, strict=True)]
    labels = cluster_labels(out)
    return [f.model_copy(update={"cluster": int(c)}) for f, c in zip(out, labels, strict=True)]


def cluster_X(findings: list[Finding]) -> np.ndarray:
    return np.array([[f.features.data_sensitivity, f.features.exposure,
                      f.features.exploit_complexity / 5.0, min(f.hours_pred or 0.0, 8.0) / 8.0]
                     for f in findings])


def cluster_info(findings: list[Finding]) -> dict:
    """k via silhouette over k in 2..6 (needs >= 4 findings; otherwise one cluster)."""
    if len(findings) < 4:
        return {"k": 1, "labels": [0] * len(findings), "inertia": {}, "silhouette": {},
                "elbow_k": 1, "best_k": 1}
    r = choose_k(cluster_X(findings))
    k = r["best_k"]
    return {"k": k, "labels": [int(x) for x in r["fits"][k].labels], "inertia": r["inertia"],
            "silhouette": r["silhouette"], "elbow_k": r["elbow_k"], "best_k": k}


def cluster_labels(findings: list[Finding]) -> list[int]:
    return cluster_info(findings)["labels"]


def analyse(run: AuditRun, raw: list[Finding], catalog: Catalog, models_dir: Path) -> None:
    run.findings = enrich(raw, catalog, models_dir)
    run.event("normalized", findings=len(run.findings))
    run.build = build_graph(run.findings, site=run.base_url, catalog=catalog)
    g = run.build.graph
    run.event("graph", nodes=len(g.nodes), edges=len(g.edges()))
    run.verdict = verdict(run.build.facts)
    run.score = readiness_score(run.verdict)
    run.event("verdict", verdict=run.verdict.verdict, score=run.score)


def execute(run: AuditRun, source: FindingSource, catalog: Catalog, models_dir: Path) -> None:
    run.status, run.started_at = "running", now_iso()
    run.event("started", mode=source.mode)
    try:
        raw = source.collect(run.base_url, run.id, collect_options(run))
        run.errors += [f"{e['sensor']}: {e['error']}" for e in getattr(source, "last_errors", [])]
        run.event("sensors", findings=len(raw), requests=getattr(source, "last_requests", None),
                  notes=list(getattr(source, "last_notes", [])))
        analyse(run, raw, catalog, models_dir)
        run.status = "done"
    except Exception as e:  # noqa: BLE001 - a failed audit must not take the API down
        run.status = "failed"
        run.errors.append(f"{type(e).__name__}: {e}")
        run.event("failed", error=run.errors[-1])
    run.finished_at = now_iso()
    run.event("finished", status=run.status)


def cheapest_path(run: AuditRun) -> list[str]:
    assert run.build is not None
    return astar(run.build.graph).nodes


def rescan(run: AuditRun, source: FindingSource, catalog: Catalog, models_dir: Path,
           target_ids: list[str]) -> dict:
    """Re-collect affected sensors only, rebuild, re-run A*; verified only when every targeted
    finding is gone and no new critical finding appeared (spec section 7)."""
    assert run.build is not None
    before_path = cheapest_path(run)
    affected = sorted({
        catalog.rules[f.rule_id].sensor
        for f in run.findings
        if f.id in set(target_ids) and f.rule_id in catalog.rules
    })
    opts = collect_options(run)
    scoped = source.mode != "fixture" and bool(affected)
    if scoped:
        opts["only_sensors"] = affected
    affected_set = set(affected) | ({"S2"} if "S3" in affected else set())
    old_all = {f.id: f for f in run.findings if f.state == "open"}
    old = {
        fid: f for fid, f in old_all.items()
        if not scoped or (f.rule_id in catalog.rules and catalog.rules[f.rule_id].sensor in affected_set)
    }
    new_raw = source.collect(run.base_url, run.id, opts)
    new = enrich(new_raw, catalog, models_dir)
    new_ids = {f.id for f in new}
    resolved = sorted(i for i in old if i not in new_ids)
    still = sorted(i for i in old if i in new_ids)
    added = sorted(i for i in new_ids if i not in old_all)
    new_critical = [f.id for f in new if f.id in added and f.severity_raw == 4]
    kept = [f.model_copy(update={"state": "verified_fixed"}) if f.id in resolved else f
            for f in run.findings if f.state == "open"]
    already = [f for f in run.findings if f.state != "open"]
    run.findings = already + kept + [f for f in new if f.id in added]
    run.build = build_graph(run.findings, site=run.base_url, catalog=catalog)
    run.verdict = verdict(run.build.facts)
    run.score = readiness_score(run.verdict)
    run.plans.clear()
    verified = bool(target_ids) and all(t in resolved for t in target_ids) and not new_critical
    run.event("rescan", resolved=len(resolved), new=len(added), verified=verified)
    return {"resolved": resolved, "still_open": still, "new": added,
            "new_critical": new_critical, "cheapest_path_before": before_path,
            "cheapest_path_after": cheapest_path(run), "verified": verified}


def fix_hours(run: AuditRun) -> Callable[[str], float]:
    by_id = {f.id: f.hours_pred or 0.5 for f in run.findings}
    return lambda fid: by_id.get(fid, 0.5)


def fixes_for(run: AuditRun):
    assert run.build is not None
    return to_fixes(run.build, fix_hours(run))
