"""The only HTTP client sensors may use (spec sections 5 and 10).

Every request: kill switch -> ownership gate -> request budget -> resolve + SSRF check ->
connect to the VALIDATED IP (pinned, so DNS cannot change between check and connect; TLS still
verifies the original hostname via SNI) -> manual redirects, max 3, each re-validated ->
body size cap. `User-Agent: LaunchAuditor/0.1 (+contact)` on everything.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Self
from urllib.parse import urljoin

import httpx

from .ssrf import Resolver, SSRFError, resolve_public, split_url, system_resolver

USER_AGENT = "LaunchAuditor/0.1 (+https://launch-auditor.example/contact)"
MAX_REDIRECTS = 3
MAX_BODY = 2_000_000
REQUEST_BUDGET = 300            # per audit, shared by every sensor
VERIFY_PATH_PREFIX = "/.well-known/launch-auditor-"


class ProbeBlocked(RuntimeError):
    """A request was refused before any network I/O (kill switch, ownership, budget)."""


class BudgetExceeded(ProbeBlocked):
    pass


@dataclass
class Resp:
    status: int
    headers: httpx.Headers
    body: bytes
    url: str
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class GuardedClient:
    verified: bool = False
    probes_enabled: bool = True
    resolver: Resolver = system_resolver
    transport: httpx.AsyncBaseTransport | None = None   # tests inject httpx.MockTransport
    budget: int = REQUEST_BUDGET
    min_interval: float = 0.0
    timeout: float = 10.0
    verify_only: bool = False     # ownership check: only the .well-known token URL may be fetched
    used: int = 0
    log: list[str] = field(default_factory=list)
    _per_route: dict[str, int] = field(default_factory=dict)
    _last: float = 0.0
    _client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> Self:
        self._client = httpx.AsyncClient(transport=self.transport, timeout=self.timeout,
                                         follow_redirects=False,
                                         headers={"User-Agent": USER_AGENT})
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._client:
            await self._client.aclose()

    def _gate(self, method: str, url: str, route_cap: int | None) -> None:
        if not self.probes_enabled:
            raise ProbeBlocked("probes are disabled (PROBES_ENABLED=false)")
        p = split_url(url)  # scheme/port/credentials check; raises SSRFError
        if self.verify_only:
            if method != "GET" or not p.path.startswith(VERIFY_PATH_PREFIX):
                raise ProbeBlocked("only the ownership token URL may be fetched before verification")
        elif not self.verified:
            raise ProbeBlocked("target ownership is not verified: no probe may run")
        if self.used >= self.budget:
            raise BudgetExceeded(f"request budget of {self.budget} per audit used up")
        if route_cap is not None:
            key = f"{p.hostname}{p.path}"
            if self._per_route.get(key, 0) >= route_cap:
                raise BudgetExceeded(f"per-route cap of {route_cap} reached for {key}")
            self._per_route[key] = self._per_route.get(key, 0) + 1

    async def request(self, method: str, url: str, *, headers: dict[str, str] | None = None,
                      route_cap: int | None = None, max_body: int = MAX_BODY) -> Resp:
        assert self._client is not None, "use `async with GuardedClient(...)`"
        cur = url
        for hop in range(MAX_REDIRECTS + 1):
            self._gate(method, cur, route_cap if hop == 0 else None)
            p = split_url(cur)
            host = p.hostname or ""
            ips = resolve_public(host, self.resolver)           # check BEFORE every request
            ip = ips[0]
            ip_s = f"[{ip}]" if ip.version == 6 else str(ip)
            port = f":{p.port}" if p.port else ""
            pinned = p._replace(netloc=f"{ip_s}{port}").geturl()
            h = {"Host": f"{host}{port}", **(headers or {})}
            if self.min_interval:
                wait = self._last + self.min_interval - time.monotonic()
                if wait > 0:
                    await _sleep(wait)
                self._last = time.monotonic()
            self.used += 1
            self.log.append(f"{method} {cur}")
            req = self._client.build_request(method, pinned, headers=h,
                                             extensions={"sni_hostname": host})
            r = await self._client.send(req, stream=True)
            try:
                chunks: list[bytes] = []
                n = 0
                truncated = False
                async for c in r.aiter_bytes():
                    n += len(c)
                    chunks.append(c)
                    if n > max_body:
                        truncated = True
                        break
            finally:
                await r.aclose()
            if r.status_code in (301, 302, 303, 307, 308) and "location" in r.headers:
                if hop == MAX_REDIRECTS:
                    raise SSRFError(f"more than {MAX_REDIRECTS} redirects")
                cur = urljoin(cur, r.headers["location"])        # re-validated at loop top
                if method != "GET" and r.status_code in (301, 302, 303):
                    method = "GET"
                continue
            return Resp(r.status_code, r.headers, b"".join(chunks)[:max_body], cur, truncated)
        raise SSRFError("redirect loop")  # pragma: no cover


async def _sleep(s: float) -> None:
    import asyncio
    await asyncio.sleep(s)


ClientFactory = Callable[..., GuardedClient]
