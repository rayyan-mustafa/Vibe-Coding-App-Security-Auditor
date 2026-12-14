"""Sensor contract (spec section 5): `async run(ctx) -> list[RawFinding]`.

Sensors only observe and report. They never decide severity (RawFinding forbids it), share one
request budget through `ctx.client`, and a crash in one sensor is logged to `ctx.errors`
(the `sensor_errors` table later) without aborting the audit.
"""
from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from engine.models import RawFinding

from .client import GuardedClient, ProbeBlocked


@dataclass
class SensorContext:
    base_url: str
    client: GuardedClient | None = None
    repo_dir: Path | None = None          # an ALREADY cloned repo; sensors never execute it
    dry_run: bool = False                 # fixtures only: demo target, no real network
    repo_public: bool = False             # can anyone read the repo? (drives SEC-* internet path)
    # S2 -> S3 hand-off. Holds the raw anon key IN MEMORY ONLY; never copied into a finding.
    shared: dict[str, Any] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)    # "skipped: ..." explanations
    timeout_s: float = 60.0


class Sensor(Protocol):
    id: str
    name: str

    async def run(self, ctx: SensorContext) -> list[RawFinding]: ...


async def run_sensors(ctx: SensorContext, sensors: Sequence[Sensor]) -> list[RawFinding]:
    """Run sensors in order (S2 must precede S3). Errors and timeouts never abort the audit."""
    out: list[RawFinding] = []
    for s in sensors:
        try:
            out.extend(await asyncio.wait_for(s.run(ctx), ctx.timeout_s))
        except ProbeBlocked as e:
            ctx.errors.append({"sensor": s.id, "error": f"blocked: {e}"})
        except TimeoutError:
            ctx.errors.append({"sensor": s.id, "error": f"timeout after {ctx.timeout_s}s"})
        except Exception as e:  # noqa: BLE001  one broken sensor must not kill the audit
            ctx.errors.append({"sensor": s.id, "error": f"{type(e).__name__}: {e}"[:300]})
    return out
