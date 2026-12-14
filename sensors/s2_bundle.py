"""S2 bundle secrets (spec section 5): fetch the HTML, download same-origin script bundles,
scan them for secrets, decode the JWT role claim. `service_role` in a public bundle is critical.

Hands the Supabase project URL, the anon key (in memory only) and table names it sees in
`.from("...")` calls to S3 through `ctx.shared`.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from engine.models import Asset, Evidence, Location, RawFinding

from .base import SensorContext
from .secretscan import scan_text

SCRIPT_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
PRELOAD_RE = re.compile(r"""<link[^>]+href=["']([^"']+\.js[^"']*)["']""", re.IGNORECASE)
SUPABASE_URL_RE = re.compile(r"https://[a-z0-9-]{3,40}\.supabase\.(?:co|in)\b")
FROM_RE = re.compile(r"""\.from\(\s*["']([A-Za-z_][A-Za-z0-9_]{0,62})["']\s*\)""")
MAX_SCRIPTS = 20


def _origin(u: str) -> tuple[str, str, int | None]:
    p = urlsplit(u)
    return p.scheme, (p.hostname or "").lower(), p.port


class BundleSensor:
    id = "S2"
    name = "bundle_secrets"

    async def run(self, ctx: SensorContext) -> list[RawFinding]:
        assert ctx.client is not None
        base = ctx.base_url.rstrip("/") + "/"
        page = await ctx.client.request("GET", base)
        refs = SCRIPT_RE.findall(page.text) + PRELOAD_RE.findall(page.text)
        urls: list[str] = []
        for ref in refs:
            u = urljoin(base, ref)
            if _origin(u) == _origin(base) and u not in urls:   # same origin only (consent scope)
                urls.append(u)
        out: list[RawFinding] = []
        tables: set[str] = set()
        for u in urls[:MAX_SCRIPTS]:
            r = await ctx.client.request("GET", u)
            if r.status != 200:
                continue
            text = r.text
            if m := SUPABASE_URL_RE.search(text):
                ctx.shared.setdefault("supabase_url", m.group(0))
            tables.update(FROM_RE.findall(text))
            for hit in scan_text(text):
                role = hit.role
                if hit.kind == "jwt" and role == "service_role":
                    rule, title, conf = "BUN-001", "service_role key shipped in the public bundle", 0.95
                elif hit.kind == "jwt" and role == "anon":
                    rule, title, conf = "BUN-003", "Supabase anon key present in the public bundle", 0.95
                    ctx.shared.setdefault("anon_key", hit.value)   # in memory only, for S3
                elif hit.kind == "jwt":
                    continue          # JWT with another/no role claim: not a known key type
                else:
                    rule, title, conf = "BUN-002", "High-entropy secret in the public bundle", 0.8
                ev = Evidence.from_secret(hit.value, confirmed=True, details={
                    "kind": hit.kind, "jwt_role": role, "signature_verified": False})
                short = (ev.secret_sha256 or "")[:8]
                ref = f"{role}_key:{short}" if role else f"{hit.kind}:{short}"
                out.append(RawFinding(
                    source="probe.bundle", rule_id=rule, title=title,
                    asset=Asset(type="secret", ref=ref),
                    location=Location(url=u, line=hit.line), evidence=ev, confidence=conf))
        ctx.shared["tables_hint"] = sorted(tables)
        return out
