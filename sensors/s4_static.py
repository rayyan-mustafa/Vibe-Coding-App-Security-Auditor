"""S4 static code scan (spec section 5): regex-based custom rules over an already-cloned repo.

Rules: route handler touching a database without any auth check (AUTH-001, AUTH-002 when it
also writes a table), `service_role` in client code (CODE-001), `dangerouslySetInnerHTML`
without a sanitizer (XSS-001), SQL built by string concatenation (SQLI-001), and SQL migrations
that create a public table without RLS (RLS-002) or add a permissive anon write policy
(RLS-003). Semgrep OSS is NOT wired in: these are the spec's custom rules, implemented directly
so the sensor runs without extra binaries. Heuristics, so confidences stay below 1.0.
Nothing in the repo is ever executed.
"""
from __future__ import annotations

import re

from engine.models import Asset, Evidence, Location, RawFinding

from .base import SensorContext
from .s1_repo import iter_files

CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs"}
DB_RE = re.compile(r"\.from\(|createClient\(|prisma\.|\bdb\.(?:query|execute|select|insert)|\bsql`")
AUTH_RE = re.compile(
    r"auth\.getUser|auth\.getSession|getSession\(|getServerSession|\bauth\(\)|currentUser|"
    r"verifyJwt|jwt\.verify|jwtVerify|req(?:uest)?\.headers\.get\(\s*[\"']authorization|"
    r"requireAuth|withAuth|getToken\(|clerk|supabase\.auth\.|getUser\(", re.IGNORECASE)
WRITE_RE = re.compile(r"\.(?:insert|update|upsert|delete)\(")
FROM_RE = re.compile(r"""\.from\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)""")
SANITIZE_RE = re.compile(r"DOMPurify|sanitize\w*\(|xss\(|sanitizeHtml")
_SQL = r"\b(?:select|insert|update|delete)\b"
SQLI_RE = re.compile(
    r"(?:query|execute|raw|sql)\s*\(\s*(?:"
    r"`[^`]*" + _SQL + r"[^`]*\$\{"
    r"|\"[^\"]*" + _SQL + r"[^\"]*\"\s*\+"
    r"|'[^']*" + _SQL + r"[^']*'\s*\+)", re.IGNORECASE)
CREATE_RE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?public\.(\w+)", re.IGNORECASE)
RLS_RE = re.compile(r"alter\s+table\s+(?:only\s+)?public\.(\w+)\s+enable\s+row\s+level\s+security",
                    re.IGNORECASE)
POLICY_RE = re.compile(
    r"create\s+policy\s+\w+\s+on\s+public\.(\w+)\s+for\s+(all|insert|update|delete)\s+"
    r"(?:to\s+(anon|public)\s+)?using\s*\(\s*true\s*\)|"
    r"create\s+policy\s+\w+\s+on\s+public\.(\w+)\s+for\s+(all|insert|update|delete)\s+to\s+"
    r"(anon|public)\b", re.IGNORECASE)


def route_of(rel: str) -> str | None:
    """Next.js file path -> URL path, for app-router `route.ts` and pages-router `pages/api`."""
    parts = rel.replace("\\", "/").split("/")
    if parts[-1].rsplit(".", 1)[0] == "route" and "app" in parts:
        i = parts.index("app")
        segs = [p for p in parts[i + 1:-1] if not (p.startswith("(") and p.endswith(")"))]
        return "/" + "/".join(segs)
    if "pages" in parts and "api" in parts[parts.index("pages"):]:
        i = parts.index("pages")
        segs = parts[i + 1:]
        segs[-1] = segs[-1].rsplit(".", 1)[0]
        if segs[-1] == "index":
            segs.pop()
        return "/" + "/".join(segs)
    return None


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _first_written_table(text: str) -> str | None:
    for m in FROM_RE.finditer(text):
        if WRITE_RE.search(text[m.end():m.end() + 160]):
            return m.group(1)
    return None


class StaticSensor:
    id = "S4"
    name = "static_code"

    async def run(self, ctx: SensorContext) -> list[RawFinding]:
        root = ctx.repo_dir
        if root is None:
            ctx.notes.append("S4 skipped: no repository supplied")
            return []
        out: list[RawFinding] = []
        created: dict[str, tuple[str, int]] = {}
        rls_on: set[str] = set()
        for f in iter_files(root):
            rel = f.relative_to(root).as_posix()
            try:
                text = f.read_text(errors="ignore")
            except OSError:
                continue
            if f.suffix == ".sql":
                self._sql(rel, text, out, created, rls_on)
            elif f.suffix in CODE_EXT:
                self._code(rel, text, out)
        for t, (rel, line) in sorted(created.items()):
            if t not in rls_on:
                out.append(RawFinding(
                    source="static.sql", rule_id="RLS-002",
                    title=f"Table '{t}' is created without enabling row-level security",
                    asset=Asset(type="db_table", ref=f"public.{t}"),
                    location=Location(file=rel, line=line),
                    evidence=Evidence(details={"basis": "migration has no ENABLE ROW LEVEL SECURITY"}),
                    confidence=0.7))
        return out

    def _sql(self, rel: str, text: str, out: list[RawFinding],
             created: dict[str, tuple[str, int]], rls_on: set[str]) -> None:
        for m in CREATE_RE.finditer(text):
            created.setdefault(m.group(1).lower(), (rel, _line(text, m.start())))
        rls_on.update(m.group(1).lower() for m in RLS_RE.finditer(text))
        for m in POLICY_RE.finditer(text):
            t = (m.group(1) or m.group(4)).lower()
            out.append(RawFinding(
                source="static.sql", rule_id="RLS-003",
                title=f"Policy on '{t}' lets anyone write to it",
                asset=Asset(type="db_table", ref=f"public.{t}"),
                location=Location(file=rel, line=_line(text, m.start())),
                evidence=Evidence(writable=True, details={"basis": "permissive write policy"}),
                confidence=0.7))

    def _code(self, rel: str, text: str, out: list[RawFinding]) -> None:
        head = "\n".join(text.splitlines()[:3])
        is_client = bool(re.search(r"""["']use client["']""", head))
        route = route_of(rel)
        if route and DB_RE.search(text) and not AUTH_RE.search(text):
            tbl = _first_written_table(text)
            m = DB_RE.search(text)
            line = _line(text, m.start()) if m else 1
            out.append(RawFinding(
                source="static.code", rule_id="AUTH-002" if tbl else "AUTH-001",
                title=f"Route {route} reaches the database without an auth check",
                asset=Asset(type="route", ref=route),
                location=Location(file=rel, line=line),
                evidence=Evidence(details={"table": tbl} if tbl else {}),
                confidence=0.75))
        m = re.search(r"service_role|SERVICE_ROLE", text)
        if m and (is_client or re.search(r"NEXT_PUBLIC_\w*SERVICE_ROLE", text)):
            out.append(RawFinding(
                source="static.code", rule_id="CODE-001",
                title="service_role key used in client-side code",
                asset=Asset(type="bundle", ref=rel), location=Location(file=rel, line=_line(text, m.start())),
                evidence=Evidence(details={"jwt_role": "service_role"}), confidence=0.85))
        m = re.search(r"dangerouslySetInnerHTML", text)
        if m and not SANITIZE_RE.search(text):
            out.append(RawFinding(
                source="static.code", rule_id="XSS-001",
                title="HTML rendered with dangerouslySetInnerHTML and no sanitizer",
                asset=Asset(type="route", ref=rel), location=Location(file=rel, line=_line(text, m.start())),
                confidence=0.7))
        m = SQLI_RE.search(text)
        if m:
            out.append(RawFinding(
                source="static.code", rule_id="SQLI-001",
                title="SQL statement built by string concatenation",
                asset=Asset(type="route", ref=rel), location=Location(file=rel, line=_line(text, m.start())),
                confidence=0.7))
