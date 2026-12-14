"""S3 Supabase RLS probe (spec section 5): read-only.

List tables from the PostgREST root (when the project exposes it) plus the table names S2 saw in
the bundle, then `GET /rest/v1/<table>?select=*&limit=1` as `anon`. Row contents are parsed only
to read the COLUMN NAMES and are dropped immediately; nothing but names and a boolean is kept.

Deliberately GET only: the probe cannot observe `anon can write` (RLS-003) or `RLS disabled`
(RLS-002) without mutating data, so those are left to S4's static analysis. An empty 200 answer
proves nothing (RLS may simply hide every row), so it yields no finding.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from engine.models import Asset, Evidence, Location, RawFinding

from .base import SensorContext

IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
MAX_TABLES = 40
ALLOWED_SUFFIXES = (".supabase.co", ".supabase.in")


def project_allowed(url: str, base_url: str) -> bool:
    """The probe may only touch the app's own backend: a Supabase project host, or the very
    host that was ownership-verified. A bundle must not be able to aim us at a third party."""
    host = (urlsplit(url).hostname or "").lower()
    return host.endswith(ALLOWED_SUFFIXES) or host == (urlsplit(base_url).hostname or "").lower()


def tables_from_root(body: str) -> list[str]:
    try:
        doc = json.loads(body)
    except ValueError:
        return []
    names: list[str] = []
    if isinstance(doc, dict):
        names += [k.lstrip("/") for k in (doc.get("paths") or {}) if isinstance(k, str)]
        names += [k for k in (doc.get("definitions") or {}) if isinstance(k, str)]
    return [n for n in names if IDENT.match(n)]


class RlsSensor:
    id = "S3"
    name = "supabase_rls"

    async def run(self, ctx: SensorContext) -> list[RawFinding]:
        assert ctx.client is not None
        url = ctx.shared.get("supabase_url")
        key = ctx.shared.get("anon_key")
        if not url or not key:
            ctx.notes.append("S3 skipped: no Supabase project URL and anon key found by S2")
            return []
        if not project_allowed(url, ctx.base_url):
            ctx.errors.append({"sensor": self.id,
                               "error": f"project host not allowed for probing: {urlsplit(url).hostname}"})
            return []
        auth = {"apikey": key, "Authorization": f"Bearer {key}"}
        root = await ctx.client.request("GET", f"{url}/rest/v1/", headers=auth)
        names = tables_from_root(root.text) if root.status == 200 else []
        for t in ctx.shared.get("tables_hint", []):
            if t not in names and IDENT.match(t):
                names.append(t)
        out: list[RawFinding] = []
        for t in sorted(dict.fromkeys(names))[:MAX_TABLES]:
            r = await ctx.client.request(
                "GET", f"{url}/rest/v1/{t}?select=*&limit=1", headers=auth)
            if r.status != 200:
                continue
            try:
                rows = json.loads(r.text)
            except ValueError:
                continue
            if not (isinstance(rows, list) and rows and isinstance(rows[0], dict)):
                continue
            cols = [c for c in rows[0] if isinstance(c, str) and IDENT.match(c)]
            del rows                                              # row contents discarded here
            out.append(RawFinding(
                source="probe.supabase_rls", rule_id="RLS-001",
                title=f"Table '{t}' readable by anon role",
                asset=Asset(type="db_table", ref=f"public.{t}"),
                location=Location(url=f"{url}/rest/v1/{t}"),
                evidence=Evidence(confirmed=True, readable=True, columns=cols, row_count_probe=1),
                confidence=0.95))
        return out
