"""S5 headers and CORS (spec section 5): GET and OPTIONS, nothing else."""
from __future__ import annotations

from urllib.parse import urlsplit

from engine.models import Asset, Evidence, Location, RawFinding

from .base import SensorContext

EVIL_ORIGIN = "https://evil.example"


class HeadersSensor:
    id = "S5"
    name = "headers_cors"

    async def run(self, ctx: SensorContext) -> list[RawFinding]:
        assert ctx.client is not None
        base = ctx.base_url.rstrip("/")
        r = await ctx.client.request("GET", base + "/")
        h = r.headers
        out: list[RawFinding] = []

        def hdr(rule: str, title: str, name: str, why: str) -> None:
            out.append(RawFinding(
                source="probe.headers", rule_id=rule, title=title,
                asset=Asset(type="header", ref=name), location=Location(url=base + "/"),
                evidence=Evidence(confirmed=True, details={"status": r.status, "why": why}),
                confidence=0.99))

        csp = h.get("content-security-policy", "")
        if not csp:
            hdr("HDR-001", "Content-Security-Policy header is missing",
                "content-security-policy", "header absent")
        if urlsplit(base).scheme == "https":
            hsts = h.get("strict-transport-security", "")
            if not hsts:
                hdr("HDR-002", "Strict-Transport-Security header is missing",
                    "strict-transport-security", "header absent")
        if "frame-ancestors" not in csp.lower() and not h.get("x-frame-options"):
            hdr("HDR-003", "Pages can be framed by any site (clickjacking)",
                "frame-ancestors", "no frame-ancestors and no X-Frame-Options")
        if h.get("x-content-type-options", "").lower() != "nosniff":
            hdr("HDR-004", "X-Content-Type-Options: nosniff is missing",
                "x-content-type-options", "header absent or not nosniff")

        # CORS: simple request and preflight, both with a hostile Origin
        probes = [
            await ctx.client.request("GET", base + "/", headers={"Origin": EVIL_ORIGIN}),
            await ctx.client.request("OPTIONS", base + "/", headers={
                "Origin": EVIL_ORIGIN, "Access-Control-Request-Method": "GET"}),
        ]
        for p in probes:
            acao = p.headers.get("access-control-allow-origin", "")
            creds = p.headers.get("access-control-allow-credentials", "").lower() == "true"
            if creds and acao in ("*", EVIL_ORIGIN):
                out.append(RawFinding(
                    source="probe.cors", rule_id="CORS-001",
                    title="CORS allows an arbitrary origin together with credentials",
                    asset=Asset(type="route", ref="/"), location=Location(url=base + "/"),
                    evidence=Evidence(confirmed=True, details={
                        "allow_origin": "wildcard" if acao == "*" else "reflected",
                        "method": "OPTIONS" if p is probes[1] else "GET"}),
                    confidence=0.95))
                break
        return out
