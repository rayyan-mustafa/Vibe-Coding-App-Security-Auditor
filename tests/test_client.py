import asyncio

import httpx
import pytest

from sensors.client import BudgetExceeded, GuardedClient, ProbeBlocked
from sensors.ssrf import SSRFError

PUB = "93.184.216.34"
RES = {"a.example": [PUB], "b.example": [PUB], "evil.example": ["10.0.0.9"],
       "rebind.example": [PUB]}


def resolver(h):
    return RES[h]


def run(coro):
    return asyncio.run(coro)


def make(handler, **kw):
    kw.setdefault("verified", True)
    return GuardedClient(resolver=resolver, transport=httpx.MockTransport(handler), **kw)


def test_unverified_target_makes_zero_requests():
    seen = []

    async def go():
        async with make(lambda r: seen.append(r) or httpx.Response(200), verified=False) as c:
            with pytest.raises(ProbeBlocked):
                await c.request("GET", "https://a.example/")
    run(go())
    assert seen == []


def test_kill_switch():
    async def go():
        async with make(lambda r: httpx.Response(200), probes_enabled=False) as c:
            with pytest.raises(ProbeBlocked, match="PROBES_ENABLED"):
                await c.request("GET", "https://a.example/")
    run(go())


def test_connects_to_pinned_validated_ip_with_host_header_and_ua():
    seen = []

    def h(r):
        seen.append(r)
        return httpx.Response(200, text="ok")

    async def go():
        async with make(h) as c:
            return await c.request("GET", "https://a.example/p?q=1")
    r = run(go())
    assert r.text == "ok"
    req = seen[0]
    assert req.url.host == PUB and req.headers["host"] == "a.example"
    assert req.extensions["sni_hostname"] == "a.example"
    assert req.headers["user-agent"].startswith("LaunchAuditor/0.1")


def test_private_resolution_blocked_before_any_request():
    seen = []

    async def go():
        async with make(lambda r: seen.append(r) or httpx.Response(200)) as c:
            with pytest.raises(SSRFError):
                await c.request("GET", "https://evil.example/")
    run(go())
    assert seen == []


def test_redirect_to_metadata_ip_blocked_and_followed_hops_revalidated():
    def h(r):
        host = r.headers["host"]
        if host == "a.example":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})
        return httpx.Response(200, text="SECRET")

    async def go():
        async with make(h) as c:
            with pytest.raises(SSRFError):
                await c.request("GET", "https://a.example/")
    run(go())


def test_redirect_to_private_name_blocked():
    def h(r):
        return httpx.Response(302, headers={"location": "https://evil.example/x"})

    async def go():
        async with make(h) as c:
            with pytest.raises(SSRFError):
                await c.request("GET", "https://a.example/")
    run(go())


def test_max_three_redirects_then_error_and_two_hops_ok():
    def chain(n):
        def h(r):
            k = int(r.url.path.strip("/") or 0)
            if k < n:
                return httpx.Response(302, headers={"location": f"/{k + 1}"})
            return httpx.Response(200, text=f"done{k}")
        return h

    async def ok():
        async with make(chain(3)) as c:
            return await c.request("GET", "https://a.example/0")
    assert run(ok()).text == "done3"

    async def too_many():
        async with make(chain(4)) as c:
            await c.request("GET", "https://a.example/0")
    with pytest.raises(SSRFError, match="redirects"):
        run(too_many())


def test_budget_and_route_cap():
    async def go():
        async with make(lambda r: httpx.Response(200), budget=3) as c:
            for _ in range(3):
                await c.request("GET", "https://a.example/")
            with pytest.raises(BudgetExceeded):
                await c.request("GET", "https://a.example/")
        async with make(lambda r: httpx.Response(200)) as c:
            for _ in range(30):
                await c.request("GET", "https://a.example/login", route_cap=30)
            with pytest.raises(BudgetExceeded, match="per-route"):
                await c.request("GET", "https://a.example/login", route_cap=30)
            await c.request("GET", "https://a.example/other", route_cap=30)
    run(go())


def test_body_cap():
    async def go():
        async with make(lambda r: httpx.Response(200, content=b"x" * 5000)) as c:
            return await c.request("GET", "https://a.example/", max_body=1000)
    r = run(go())
    assert len(r.body) == 1000 and r.truncated


def test_verify_only_client_may_fetch_only_the_token_url():
    async def go():
        async with make(lambda r: httpx.Response(200, text="t"), verified=False,
                        verify_only=True) as c:
            await c.request("GET", "https://a.example/.well-known/launch-auditor-abc.txt")
            for method, url in (("GET", "https://a.example/"), ("GET", "https://a.example/api"),
                                ("POST", "https://a.example/.well-known/launch-auditor-abc.txt")):
                with pytest.raises(ProbeBlocked):
                    await c.request(method, url)
    run(go())


def test_scheme_and_port_rejected():
    async def go():
        async with make(lambda r: httpx.Response(200)) as c:
            for u in ("file:///etc/passwd", "http://a.example:22/", "ftp://a.example/"):
                with pytest.raises(SSRFError):
                    await c.request("GET", u)
    run(go())
