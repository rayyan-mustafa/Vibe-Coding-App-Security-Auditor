"""`SensorSource`: the live `FindingSource` the API plugs in (replaces `FixtureSource`).

collect() = clone repo (optional) -> S2, S3, S5, S1, S4 behind one `GuardedClient` (shared
300-request budget, SSRF guard, ownership gate) -> `normalize` with the rule catalog.
S2 runs before S3 because S3 needs the anon key and project URL S2 finds.
"""
from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Callable
from pathlib import Path

import httpx

from engine.catalog import Catalog
from engine.models import Finding, normalize

from .base import Sensor, SensorContext, run_sensors
from .client import GuardedClient
from .gitclone import clone_repo
from .s1_repo import RepoSecretsSensor
from .s2_bundle import BundleSensor
from .s3_rls import RlsSensor
from .s4_static import StaticSensor
from .s5_headers import HeadersSensor
from .ssrf import Resolver, system_resolver

RepoProvider = Callable[[str, Path], object]   # (repo_url, empty dest dir) -> clones into dest


SENSOR_ORDER = ("S2", "S3", "S5", "S1", "S4")
SENSOR_CLASSES: dict[str, type[Sensor]] = {
    "S1": RepoSecretsSensor,
    "S2": BundleSensor,
    "S3": RlsSensor,
    "S4": StaticSensor,
    "S5": HeadersSensor,
}


def default_sensors(only_sensors: set[str] | None = None) -> list[Sensor]:
    if not only_sensors:
        return [SENSOR_CLASSES[k]() for k in SENSOR_ORDER]
    wanted = set(only_sensors)
    if "S3" in wanted:
        wanted.add("S2")  # S3 requires project URL + anon key discovered by S2
    return [SENSOR_CLASSES[k]() for k in SENSOR_ORDER if k in wanted]


class SensorSource:
    def __init__(self, catalog: Catalog, *, mode: str = "live", resolver: Resolver = system_resolver,
                 transport: httpx.AsyncBaseTransport | None = None,
                 repo_provider: RepoProvider | None = None, min_interval: float = 0.0,
                 probes_enabled: bool = True) -> None:
        self.catalog = catalog
        self.mode = mode
        self.resolver = resolver
        self.transport = transport
        self.repo_provider: RepoProvider = repo_provider or (
            lambda url, dest: clone_repo(url, dest, resolver=resolver))
        self.min_interval = min_interval
        self.probes_enabled = probes_enabled
        self.last_errors: list[dict[str, str]] = []
        self.last_notes: list[str] = []
        self.last_requests = 0

    @classmethod
    def dry_run(cls, catalog: Catalog) -> SensorSource:
        """Sensors against the bundled demo target: no network, no clone."""
        from demo_target import repo as demo_repo
        from demo_target import site as demo_site
        return cls(catalog, mode="dry_run", resolver=demo_site.resolver,
                   transport=demo_site.transport(),
                   repo_provider=lambda url, dest: demo_repo.materialize(dest))

    def collect(self, base_url: str, audit_id: str, options: dict) -> list[Finding]:
        # `verified` is set by the API only after the ownership gate; default is closed.
        verified = options.get("verified") is True
        repo_url = options.get("repo_url")
        only_raw = options.get("only_sensors")
        only_set = set(only_raw) if only_raw else None
        sensors = default_sensors(only_set)
        needs_repo = only_set is None or bool(only_set & {"S1", "S4"})
        with tempfile.TemporaryDirectory(prefix="auditor-") as tmp:
            repo_dir: Path | None = None
            errors: list[dict[str, str]] = []
            if repo_url and verified and self.probes_enabled and needs_repo:
                try:
                    dest = Path(tmp) / "repo"
                    self.repo_provider(repo_url, dest)
                    repo_dir = dest
                except Exception as e:  # noqa: BLE001  a failed clone must not abort the audit
                    errors.append({"sensor": "clone", "error": f"{type(e).__name__}: {e}"[:300]})
            client = GuardedClient(verified=verified, probes_enabled=self.probes_enabled,
                                   resolver=self.resolver, transport=self.transport,
                                   min_interval=self.min_interval)
            ctx = SensorContext(base_url, client, repo_dir=repo_dir, dry_run=self.mode == "dry_run")

            async def go() -> list:
                async with client:
                    return await run_sensors(ctx, sensors)
            raws = asyncio.run(go())
            self.last_errors = errors + ctx.errors
            self.last_notes = ctx.notes
            self.last_requests = client.used
        return normalize(raws, audit_id, catalog=self.catalog.rules)
