"""Deterministic PR templates and GitHub PR opener (spec section 7).

Templates:
- F-RLS-01: SQL migration ONLY when exactly one owner uuid column exists
  (`user_id`, `owner_id`, `created_by`, `profile_id`); otherwise prompt-only.
- F-HDR-01: `lib/security-headers.ts` + `next.config.mjs` patch for known simple shape.
- F-SEC-01: `.gitignore` patch + rotation checklist (never rewrites git history).
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from engine.graph_builder import FixTarget
from engine.models import Finding

OWNER_COLUMNS = ("user_id", "owner_id", "created_by", "profile_id")

SECURITY_HEADERS_TS = """export const securityHeaders = [
  {
    key: "Content-Security-Policy",
    value: "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
  },
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  {
    key: "X-Content-Type-Options",
    value: "nosniff",
  },
  {
    key: "X-Frame-Options",
    value: "DENY",
  },
  {
    key: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
  },
];
"""

DEFAULT_NEXT_CONFIG_MJS = """import { securityHeaders } from "./lib/security-headers.mjs";

/** @type {import('next').NextConfig} */
const nextConfig = {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
"""


@dataclass(frozen=True)
class PrBundle:
    fix_key: str
    branch: str
    title: str
    body: str
    files: dict[str, str]



RATE_LIMIT_MIDDLEWARE_TS = """import { NextRequest, NextResponse } from "next/server";

const buckets = new Map<string, { tokens: number; updatedAt: number }>();
const CAPACITY = 10;
const REFILL_PER_SEC = 0.2;

export function middleware(req: NextRequest) {
  if (!req.nextUrl.pathname.startsWith("/api/")) return NextResponse.next();
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const now = Date.now() / 1000;
  const cur = buckets.get(ip) ?? { tokens: CAPACITY, updatedAt: now };
  const tokens = Math.min(CAPACITY, cur.tokens + (now - cur.updatedAt) * REFILL_PER_SEC);
  if (tokens < 1) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429, headers: { "Retry-After": "5" } });
  }
  buckets.set(ip, { tokens: tokens - 1, updatedAt: now });
  return NextResponse.next();
}
"""

def detect_owner_column(columns: list[str]) -> str | None:
    """Return the unique owner uuid column if exactly one matches, else None."""
    col_set = {c.strip().lower() for c in columns if c.strip()}
    matches = [c for c in OWNER_COLUMNS if c in col_set]
    return matches[0] if len(matches) == 1 else None


def rls_migration_sql(table_ref: str, columns: list[str]) -> str | None:
    """Build deterministic RLS migration SQL if table has a single owner column."""
    col = detect_owner_column(columns)
    if col is None:
        return None
    raw_name = table_ref.split(".")[-1]
    t = re.sub(r"[^a-zA-Z0-9_]", "_", raw_name)
    return "\n".join([
        "-- F-RLS-01 template (generated only when table has a single uuid owner column)",
        f"alter table public.{t} enable row level security;",
        f"create policy {t}_owner_select on public.{t} for select using (auth.uid() = {col});",
        f"create policy {t}_owner_insert on public.{t} for insert with check (auth.uid() = {col});",
        (f"create policy {t}_owner_update on public.{t} for update "
         f"using (auth.uid() = {col}) with check (auth.uid() = {col});"),
        f"create policy {t}_owner_delete on public.{t} for delete using (auth.uid() = {col});",
        "",
    ])


def patch_next_config(existing: str | None = None) -> tuple[str, str]:
    """Return (path, content) for next.config.mjs if simple shape or fresh config."""
    if existing is None or not existing.strip():
        return "next.config.mjs", DEFAULT_NEXT_CONFIG_MJS
    if "headers()" in existing or "headers:" in existing:
        return "lib/next-headers-snippet.mjs", DEFAULT_NEXT_CONFIG_MJS
    m = re.search(r"(const\s+nextConfig\s*=\s*\{)([\s\S]*?)(\};)", existing)
    if m and "export default nextConfig" in existing:
        inner = m.group(2).rstrip()
        if inner and not inner.endswith(","):
            inner += ","
        patched_obj = (
            f"{m.group(1)}{inner}\n"
            '  async headers() {\n    return [{ source: "/(.*)", headers: securityHeaders }];\n  },\n'
            f"{m.group(3)}"
        )
        header_import = 'import { securityHeaders } from "./lib/security-headers.mjs";\n'
        content = header_import + existing[: m.start()] + patched_obj + existing[m.end() :]
        return "next.config.mjs", content
    m_cjs = re.search(r"(module\.exports\s*=\s*\{)([\s\S]*?)(\};?)", existing)
    if m_cjs:
        inner = m_cjs.group(2).rstrip()
        if inner and not inner.endswith(","):
            inner += ","
        patched_obj = (
            f"{m_cjs.group(1)}{inner}\n"
            '  async headers() {\n    return [{ source: "/(.*)", headers: securityHeaders }];\n  },\n'
            f"{m_cjs.group(3)}"
        )
        header_req = 'const { securityHeaders } = require("./lib/security-headers.js");\n'
        content = header_req + existing[: m_cjs.start()] + patched_obj + existing[m_cjs.end() :]
        return "next.config.js", content
    return "lib/next-headers-snippet.mjs", DEFAULT_NEXT_CONFIG_MJS


def headers_template_files(existing_next_config: str | None = None) -> dict[str, str]:
    cfg_path, cfg_content = patch_next_config(existing_next_config)
    return {
        "lib/security-headers.mjs": SECURITY_HEADERS_TS,
        cfg_path: cfg_content,
    }


def sec_template_files(
    findings: list[Finding], existing_gitignore: str = ""
) -> dict[str, str]:
    paths = sorted({f.location.file for f in findings if f.location.file})
    lines = [ln for ln in existing_gitignore.splitlines() if ln.strip()]
    for p in paths:
        if p not in lines:
            lines.append(p)
    if ".env*" not in lines and ".env" not in lines:
        lines.append(".env*")
    checklist = [
        "# Secret Rotation Checklist (F-SEC-01)",
        "",
        "Deleting a secret from the working tree does not remove it from git history.",
        "Complete these steps before marking the fix verified:",
        "",
    ]
    for f in findings:
        where = f.location.file or f.asset.ref
        pre = f.evidence.secret_prefix or "key"
        checklist.append(f"- [ ] Rotate `{pre}...` found in `{where}` (`{f.rule_id}`)")
    checklist.append("- [ ] Confirm `.env*` / secret files are listed in `.gitignore`")
    return {
        ".gitignore": "\n".join(lines) + "\n",
        "ROTATION_CHECKLIST.md": "\n".join(checklist) + "\n",
    }


def build_pr_bundle(
    target: FixTarget,
    findings: list[Finding],
    existing_next_config: str | None = None,
    existing_gitignore: str = "",
    has_existing_middleware: bool = False,
    existing_env_example: str = "",
) -> PrBundle:
    fid = target.fix_id
    slug = re.sub(r"[^a-z0-9-]+", "-", target.asset_ref.lower()).strip("-")[:32] or "fix"
    branch = f"launch-auditor/{fid.lower()}-{slug}"

    if fid == "F-RLS-01":
        cols = sorted({c for f in findings for c in f.evidence.columns})
        sql = rls_migration_sql(target.asset_ref, cols)
        if sql is None:
            raise ValueError(
                "cannot generate deterministic RLS migration: table must have exactly one owner "
                "column (user_id, owner_id, created_by, profile_id); use the fix prompt instead"
            )
        t_name = re.sub(r"[^a-zA-Z0-9_]", "_", target.asset_ref.split(".")[-1])
        return PrBundle(
            fix_key=target.key,
            branch=branch,
            title=f"fix(security): enable RLS owner policies on public.{t_name}",
            body=(
                f"Enables Row-Level Security on `public.{t_name}` and restricts "
                "`select`/`insert`/`update`/`delete` to `auth.uid()`.\n\n"
                "Generated deterministically by Launch-Readiness Auditor (`F-RLS-01`)."
            ),
            files={f"supabase/migrations/20261214_fix_rls_{t_name}.sql": sql},
        )

    if fid == "F-HDR-01":
        files = headers_template_files(existing_next_config)
        return PrBundle(
            fix_key=target.key,
            branch=branch,
            title="fix(security): add browser security headers (CSP, HSTS, X-Frame-Options)",
            body=(
                "Adds `Content-Security-Policy`, `Strict-Transport-Security`, "
                "`X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`.\n\n"
                "Generated deterministically by Launch-Readiness Auditor (`F-HDR-01`)."
            ),
            files=files,
        )

    if fid == "F-SEC-01":
        files = sec_template_files(findings, existing_gitignore)
        return PrBundle(
            fix_key=target.key,
            branch=branch,
            title="fix(security): ignore secret files and add rotation checklist",
            body=(
                "Updates `.gitignore` and adds `ROTATION_CHECKLIST.md`.\n"
                "Note: git history is never rewritten automatically; rotate exposed keys.\n\n"
                "Generated deterministically by Launch-Readiness Auditor (`F-SEC-01`)."
            ),
            files=files,
        )

    if fid == "F-RATE-01":
        if has_existing_middleware:
            raise ValueError(
                "middleware.ts already exists; merge the rate-limit snippet using the fix prompt"
            )
        return PrBundle(
            fix_key=target.key,
            branch=branch,
            title="fix(security): add in-memory token-bucket rate limiting in middleware.ts",
            body=(
                f"Adds `middleware.ts` rate limiting for `{target.asset_ref}`.\n\n"
                "Generated deterministically by Launch-Readiness Auditor (`F-RATE-01`)."
            ),
            files={"middleware.ts": RATE_LIMIT_MIDDLEWARE_TS},
        )

    if fid == "F-ENV-01":
        env_lines = [ln for ln in existing_env_example.splitlines() if ln.strip()]
        renamed_lines: list[str] = []
        for ln in env_lines:
            if ln.startswith("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE") or ln.startswith("NEXT_PUBLIC_") and any(
                k in ln.upper() for k in ("SECRET", "KEY", "TOKEN")
            ) and "ANON" not in ln.upper():
                renamed_lines.append(ln.replace("NEXT_PUBLIC_", "", 1))
            else:
                renamed_lines.append(ln)
        if not any("SUPABASE_SERVICE_ROLE_KEY=" in ln for ln in renamed_lines):
            renamed_lines.append("SUPABASE_SERVICE_ROLE_KEY=replace_with_rotated_server_key")
        return PrBundle(
            fix_key=target.key,
            branch=branch,
            title="fix(security): move secret env vars off NEXT_PUBLIC_ prefix",
            body=(
                "Renames secret `NEXT_PUBLIC_*` variables in `.env.example` to server-only names.\n"
                "Note: client-side usages must still be moved to server routes (see fix prompt) "
                "and exposed keys must be rotated.\n\n"
                "Generated deterministically by Launch-Readiness Auditor (`F-ENV-01`)."
            ),
            files={".env.example": "\n".join(renamed_lines) + "\n"},
        )

    raise ValueError(f"no deterministic PR template for {fid}; use the fix prompt")


def parse_github_repo(repo_url: str) -> tuple[str, str]:
    p = urlsplit(repo_url.strip())
    if p.scheme not in ("http", "https") or p.netloc.lower() != "github.com":
        raise ValueError("repo_url must be a https://github.com/<owner>/<repo> URL")
    parts = [x for x in p.path.strip("/").split("/") if x]
    if len(parts) < 2:
        raise ValueError("repo_url must include owner and repository name")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    return owner, repo


def open_github_pr(
    repo_url: str,
    bundle: PrBundle,
    token: str,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, str]:
    """Create branch, commit deterministic template files, and open a GitHub PR."""
    owner, repo = parse_github_repo(repo_url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "LaunchAuditor/0.1",
    }
    base = f"https://api.github.com/repos/{owner}/{repo}"
    with httpx.Client(headers=headers, timeout=15.0, transport=transport) as client:
        repo_r = client.get(base)
        repo_r.raise_for_status()
        default_branch = repo_r.json().get("default_branch", "main")

        ref_r = client.get(f"{base}/git/ref/heads/{default_branch}")
        ref_r.raise_for_status()
        base_sha = ref_r.json()["object"]["sha"]

        mk_ref = client.post(
            f"{base}/git/refs",
            json={"ref": f"refs/heads/{bundle.branch}", "sha": base_sha},
        )
        if mk_ref.status_code not in (201, 422):
            mk_ref.raise_for_status()

        for path, content in bundle.files.items():
            existing_sha: str | None = None
            get_f = client.get(f"{base}/contents/{path}", params={"ref": bundle.branch})
            if get_f.status_code == 200:
                existing_sha = get_f.json().get("sha")
            payload: dict[str, str] = {
                "message": bundle.title,
                "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                "branch": bundle.branch,
            }
            if existing_sha:
                payload["sha"] = existing_sha
            put_f = client.put(f"{base}/contents/{path}", json=payload)
            put_f.raise_for_status()

        pr_r = client.post(
            f"{base}/pulls",
            json={
                "title": bundle.title,
                "head": bundle.branch,
                "base": default_branch,
                "body": bundle.body,
            },
        )
        pr_r.raise_for_status()
        pr_data = pr_r.json()
        return {
            "pr_url": pr_data["html_url"],
            "branch": bundle.branch,
            "number": str(pr_data.get("number", "")),
        }
