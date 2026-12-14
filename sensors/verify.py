"""Ownership verification (spec section 10).

A target is verified when EITHER
  * a DNS TXT record `launch-auditor-verify=<token>` exists on the host (or a parent domain), or
  * `/.well-known/launch-auditor-<token>.txt` on the site contains exactly the token (or
    `launch-auditor-verify=<token>`) and is not HTML (a reflecting 404 page must not pass).
The .well-known fetch is the only request allowed before verification and goes through the
SSRF-guarded client. Re-verification is required every 30 days.
"""
from __future__ import annotations

import asyncio
import hmac
from collections.abc import Callable
from urllib.parse import urlsplit

from .client import GuardedClient
from .ssrf import Resolver, SSRFError, system_resolver

TTL_DAYS = 30
TxtLookup = Callable[[str], list[str]]


def dns_txt_lookup(name: str) -> list[str]:
    import dns.exception
    import dns.resolver
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.exception.DNSException, OSError):
        return []
    return ["".join(s.decode() for s in r.strings) for r in ans]


def _candidates(host: str) -> list[str]:
    """host, then each parent down to two labels (no public-suffix list: `a.co.uk` is tried
    as `co.uk` too, which only ever asks DNS for a record the real owner would have to set)."""
    labels = host.lower().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(max(len(labels) - 1, 1))]


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def check_dns(host: str, token: str, lookup: TxtLookup) -> bool:
    want = f"launch-auditor-verify={token}"
    return any(_same(v.strip().strip('"'), want) for name in _candidates(host)
               for v in lookup(name))


async def check_well_known(base_url: str, token: str, *, resolver: Resolver = system_resolver,
                           transport: object | None = None) -> bool:
    p = urlsplit(base_url)
    url = f"{p.scheme}://{p.netloc}/.well-known/launch-auditor-{token}.txt"
    async with GuardedClient(verify_only=True, resolver=resolver, transport=transport,  # type: ignore[arg-type]
                             budget=4) as c:
        r = await c.request("GET", url, max_body=512)
    if r.status != 200 or "html" in r.headers.get("content-type", "").lower():
        return False
    body = r.text.strip()
    return _same(body, token) or _same(body, f"launch-auditor-verify={token}")


def verify_ownership(base_url: str, token: str, *, resolver: Resolver = system_resolver,
                     lookup: TxtLookup = dns_txt_lookup,
                     transport: object | None = None) -> dict:
    """-> {"verified": bool, "method": "dns_txt"|"well_known"|None, "detail": str}."""
    host = urlsplit(base_url).hostname or ""
    try:
        if check_dns(host, token, lookup):
            return {"verified": True, "method": "dns_txt", "detail": f"TXT record on {host}"}
    except Exception as e:  # noqa: BLE001  DNS trouble must not hide the .well-known route
        dns_err = f"dns: {type(e).__name__}"
    else:
        dns_err = "dns: no matching TXT record"
    try:
        if asyncio.run(check_well_known(base_url, token, resolver=resolver, transport=transport)):
            return {"verified": True, "method": "well_known", "detail": "token file found"}
        return {"verified": False, "method": None, "detail": f"{dns_err}; well-known: not found"}
    except (SSRFError, OSError, RuntimeError) as e:
        return {"verified": False, "method": None, "detail": f"{dns_err}; well-known: {e}"}
