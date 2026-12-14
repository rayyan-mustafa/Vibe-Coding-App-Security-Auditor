"""`--dry-run`: run sensors against the bundled demo target (virtual site + generated repo).
No outbound request is ever made: the transport is an in-process mock."""
from __future__ import annotations

from demo_target import BASE_URL
from demo_target import site as demo_site

from .base import SensorContext
from .client import GuardedClient


def dry_run_client() -> GuardedClient:
    return GuardedClient(verified=True, resolver=demo_site.resolver,
                         transport=demo_site.transport())


def dry_run_context() -> SensorContext:
    return SensorContext(base_url=BASE_URL, client=dry_run_client(), dry_run=True)
