"""Live wiring (`SENSORS=live` or `SENSORS=dry_run`): real ownership check, SSRF guard on target
URLs, and the sensor-backed finding source. Fixture mode stays the default."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import FastAPI

from engine.catalog import load_catalog
from sensors.source import SensorSource
from sensors.ssrf import system_resolver, validate_url
from sensors.verify import verify_ownership

from .app import TargetRec, create_app
from .settings import Settings


def build_live_app(settings: Settings | None = None, mode: str = "live") -> FastAPI:
    settings = settings or Settings.from_env()
    cat = load_catalog()
    if mode == "dry_run":
        from demo_target import site as demo_site
        resolver: Callable[[str], list[str]] = demo_site.resolver
        source = SensorSource.dry_run(cat)

        def verifier(t: TargetRec) -> dict:   # the demo target has no DNS: dry-run auto-verifies
            return {"verified": True, "method": "dry_run"}
    else:
        resolver = system_resolver
        source = SensorSource(cat, min_interval=0.05, probes_enabled=settings.probes_enabled)

        def verifier(t: TargetRec) -> dict:
            return verify_ownership(t.base_url, t.verify_token)
    return create_app(settings, source, verifier,
                      url_check=lambda u: validate_url(u, resolver) and None)
