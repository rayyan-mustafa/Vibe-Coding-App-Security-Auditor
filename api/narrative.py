"""Plain-English card text and fix prompts. Deterministic templates: the LLM only ever polishes
wording (spec section 7) and never decides anything. No graph/algorithm jargon in any string."""
from __future__ import annotations

from engine.graph_builder import Build, FixTarget
from engine.models import Finding
from engine.core.search import dfs_all_paths

from .fixes import rls_migration_sql

TOOLS = {"cursor": "Cursor", "lovable": "Lovable", "antigravity": "Antigravity",
         "claude_code": "Claude Code"}


def _pretty(node_id: str) -> str:
    kind, _, name = node_id.partition(":")
    if node_id == "db:*":
        return "your whole database"
    if kind == "db":
        return f"the `{name.split('.')[-1]}` table"
    if kind == "aws_bucket":
        return f"the `{name}` storage bucket"
    if kind == "aws_db":
        return f"the `{name}` database"
    return name


def _name(label: str) -> str:
    _, _, rest = label.partition("`")
    return f"`{rest.split('`')[0]}`" if rest else label


def reach_of(build: Build, target: FixTarget) -> list[str]:
    """Things an attacker reaches through paths that this fix would cut (highest risk first)."""
    ids = set(target.edge_ids)
    seen: list[str] = []
    for p in dfs_all_paths(build.graph):
        if ids & {e.id for e in p} and p[-1].dst not in seen:
            seen.append(p[-1].dst)
    return [_pretty(n) for n in seen[:3]]


def _rules(fs: list[Finding]) -> set[str]:
    return {f.rule_id for f in fs}


def issue_text(target: FixTarget, build: Build, fs: list[Finding]) -> str:
    ref, rules, f0 = target.asset_ref, _rules(fs), fs[0]
    fid = target.fix_id
    if fid == "F-RLS-01":
        verb = "read and change" if "RLS-003" in rules else "read"
        cols = sorted({c for f in fs for c in f.evidence.columns})
        extra = f" Exposed columns include {', '.join(cols[:4])}." if cols else ""
        s = (f"Anyone on the internet can {verb} your `{ref.split('.')[-1]}` table without "
             f"logging in.{extra}")
    elif fid == "F-ENV-01":
        pre = f0.evidence.secret_prefix
        what = "A powerful database key" if "BUN-001" in rules or "CODE-001" in rules \
            else "A secret"
        s = (f"{what}{f' (starts with {pre})' if pre else ''} ships in your public JavaScript. "
             "Anyone can copy it from the browser.")
    elif fid == "F-SEC-01":
        hist = rules == {"SEC-002"}
        s = (f"A secret is {'in your git history' if hist else 'committed in your repository'}. "
             "Deleting the file is not enough: the key must be replaced.")
    elif fid == "F-AUTH-01":
        s = f"The route `{ref}` can be called without logging in."
        if "AUTH-002" in rules:
            s += " It writes to your database."
    elif fid == "F-LLM-01":
        bits = []
        if "LLM-001" in rules:
            bits.append("can be talked into ignoring its instructions")
        if "LLM-002" in rules:
            bits.append("can run tools on a stranger's behalf")
        if "LLM-003" in rules:
            bits.append("has personal data in its context")
        s = f"Your AI endpoint `{ref}` {' and '.join(bits)}."
    elif fid == "F-CORS-01":
        s = f"`{ref}` lets any website make logged-in requests on behalf of your users."
    elif fid == "F-DEP-01":
        s = f"The package `{ref}` has a known critical vulnerability that your code uses."
    elif fid == "F-HDR-01":
        s = f"Your site is missing the `{ref}` browser protection header."
    elif fid == "F-RATE-01":
        s = f"`{ref}` has no limit on repeated requests, so passwords can be guessed at speed."
    elif fid == "F-AWS-01":
        s = f"The storage bucket `{ref}` is public and holds sensitive data."
    elif fid == "F-AWS-02":
        s = f"The firewall group `{ref}` exposes a database or SSH port to the whole internet."
    elif fid == "F-XSS-01":
        s = f"The page `{ref}` renders unescaped HTML with `dangerouslySetInnerHTML`, allowing script injection."
    elif fid == "F-SQLI-01":
        s = f"The route `{ref}` builds a SQL query by concatenating untrusted input."
    elif fid == "F-AWS-03":
        s = f"The IAM role `{ref}` grants wildcard permissions and can be assumed too broadly."
    else:
        s = f0.title
    reach = [r for r in reach_of(build, target) if _name(r) not in s]
    if "your whole database" in reach:
        reach = ["your whole database"]
    if reach:
        s += f" An attacker can get to {', '.join(reach)}."
    return s


def minutes_badge(hours: float) -> str:
    m = max(5, round(hours * 60 / 5.0) * 5)
    return f"~{m} min" if m < 90 else f"~{hours:.1f} h"


_STEPS = {
    "F-RLS-01": "Enable row level security on `{ref}` and add policies so a signed-in user can "
                "only read and write their own rows (match auth.uid() to the owner column). "
                "Never grant the anon role access to this table.",
    "F-ENV-01": "Remove this key from all client code and build output. Use it only in "
                "server-side code. Do not put it in any NEXT_PUBLIC_* variable. Rotate the key "
                "in the Supabase dashboard because it was exposed.",
    "F-SEC-01": "Add the file to .gitignore and move the secret to an environment variable. "
                "Rotate the secret with its provider. Do not rewrite git history.",
    "F-AUTH-01": "Add an authentication check at the top of `{ref}` that returns 401 for "
                 "anonymous callers and 403 when the user lacks permission.",
    "F-LLM-01": "Keep system instructions separate from user input, allow-list the tools this "
                "endpoint may call, filter the model's output, and never put secrets or other "
                "users' data in the prompt.",
    "F-CORS-01": "Replace the wildcard origin with an exact allow-list of your own origins when "
                 "credentials are allowed.",
    "F-DEP-01": "Upgrade `{ref}` to a patched version and re-run your install and tests.",
    "F-HDR-01": "Add the missing security headers (Content-Security-Policy, "
                "Strict-Transport-Security, X-Content-Type-Options, frame-ancestors).",
    "F-RATE-01": "Add rate limiting (for example 5 attempts per minute per IP) to `{ref}`.",
    "F-AWS-01": "Turn on S3 Block Public Access for `{ref}` and remove public ACLs/policies.",
    "F-AWS-02": "Remove the 0.0.0.0/0 rule on database/SSH ports from `{ref}`; allow only "
                "known addresses.",
    "F-XSS-01": "Remove `dangerouslySetInnerHTML` in `{ref}` or sanitise HTML with DOMPurify "
                "before rendering.",
    "F-SQLI-01": "Replace raw SQL string concatenation in `{ref}` with parameterised queries "
                 "or your ORM's query builder.",
    "F-AWS-03": "Replace `*` actions/resources in IAM role `{ref}` with least-privilege "
                "permissions and restrict the trust policy.",
}

_RULE_STEPS: dict[str, str] = {
    "RLS-001": "Enable RLS on `{ref}` and restrict `SELECT` to `auth.uid() = <owner_col>` so anonymous callers cannot read rows.",
    "RLS-002": "Turn on `ALTER TABLE {ref} ENABLE ROW LEVEL SECURITY;` in a migration so Postgres enforces row policies.",
    "RLS-003": "Remove `INSERT`/`UPDATE`/`DELETE` grants from the `anon` role on `{ref}` and require `auth.uid()` ownership checks.",
    "BUN-001": "Remove the `service_role` JWT from client code/bundles (`NEXT_PUBLIC_*`), move it to server-only env vars, and rotate the key in Supabase.",
    "BUN-002": "Strip the third-party API secret from client-side code (`{ref}`), proxy calls through a server API route, and rotate the exposed key.",
    "BUN-003": "Confirm `{ref}` is only the public anon key and that every table it accesses has strict RLS policies enabled.",
    "SEC-001": "Remove the hardcoded secret from `{ref}`, load it from `process.env`, add the file to `.gitignore`, and rotate the key.",
    "SEC-002": "Rotate the secret that appeared in git history for `{ref}` immediately; deleting it in a later commit does not revoke it.",
    "SEC-003": "Verify the committed anon key in `{ref}` is paired with RLS on all tables; avoid committing `.env` files by adding them to `.gitignore`.",
    "AUTH-001": "Add a session/JWT check at the top of `{ref}` and return `401` when unauthenticated or `403` when unauthorized.",
    "AUTH-002": "Require an authenticated session and ownership check at the start of `{ref}` before performing any database write.",
    "CODE-001": "Replace the `service_role` Supabase client in `{ref}` with the user-scoped server client (`createServerClient`) so RLS is respected.",
    "XSS-001": "Remove `dangerouslySetInnerHTML` in `{ref}` or sanitize the HTML string with `DOMPurify.sanitize(...)` before rendering.",
    "SQLI-001": "Replace string-concatenated SQL in `{ref}` with parameterized placeholders (`$1`, `$2`) or typed ORM/Supabase query builders.",
    "HDR-001": "Add a `Content-Security-Policy` header in `next.config` (e.g. `default-src 'self'; frame-ancestors 'none'; object-src 'none'`).",
    "HDR-002": "Add `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` on all HTTPS responses.",
    "HDR-003": "Add `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing on responses.",
    "HDR-004": "Add `frame-ancestors 'none'` (in CSP) or `X-Frame-Options: DENY` to block clickjacking.",
    "CORS-001": "Replace `Access-Control-Allow-Origin: *` (or reflected Origin) on `{ref}` with an explicit allow-list when credentials are enabled.",
    "RATE-001": "Add per-IP/account rate limiting (e.g. 5 attempts/min) on `{ref}` returning HTTP `429` with `Retry-After`.",
    "RATE-002": "Add per-IP/user rate limiting to `{ref}` to prevent abuse and brute-force traffic.",
    "DEP-001": "Upgrade `{ref}` to the patched version reported by OSV/`npm audit`, regenerate your lockfile, and re-run tests.",
    "LLM-001": "Separate system instructions from untrusted user messages on `{ref}` and validate/escape user-controlled fields.",
    "LLM-002": "Allow-list safe read-only tools on `{ref}` and require explicit server-side authorization before any write tool runs.",
    "LLM-003": "Remove PII and other users' records from the prompt context sent to `{ref}`, or scope retrieval strictly to `auth.uid()`.",
    "AWS-001": "Enable S3 Block Public Access on bucket `{ref}` and remove public `AllUsers`/`AuthenticatedUsers` ACLs or bucket policies.",
    "AWS-002": "Remove `0.0.0.0/0` ingress rules on database/SSH ports (`22`, `3306`, `5432`) in security group `{ref}`.",
    "AWS-003": "Replace wildcard `*` actions/resources in IAM role `{ref}` with least-privilege permissions and tighten its trust policy.",
}


def rule_step(rule_id: str, ref: str) -> str:
    """Return rule-specific remediation guidance for any catalog rule_id."""
    tmpl = _RULE_STEPS.get(rule_id)
    if tmpl:
        return tmpl.format(ref=ref)
    return f"Remediate {rule_id} on `{ref}`."


def _accept(target: FixTarget, base: str, fs: list[Finding]) -> str:
    ref, fid = target.asset_ref, target.fix_id
    if fid == "F-RLS-01":
        t = ref.split(".")[-1]
        return (f'curl -s "{base}/rest/v1/{t}?select=*&limit=1" -H "apikey: $ANON_KEY" '
                "-> must return [] or a 401/403 error, never rows.")
    if fid == "F-AUTH-01":
        return f"curl -i -X POST {base}{ref} -> must return 401 or 403 without a session."
    if fid == "F-HDR-01":
        return f"curl -sI {base} -> response must include the header named above."
    if fid == "F-ENV-01":
        return "Search the built JavaScript (`.next/static`) for the key prefix -> 0 matches."
    if fid == "F-SEC-01":
        return "`git ls-files` no longer lists the file and the old secret is revoked."
    if fid == "F-CORS-01":
        return (f'curl -sI {base}{ref} -H "Origin: https://evil.example" -> must not echo that '
                "origin in Access-Control-Allow-Origin.")
    if fid == "F-XSS-01":
        return f"Inspect `{ref}`: no unsanitised `dangerouslySetInnerHTML` remains and `<script>` payloads are escaped."
    if fid == "F-SQLI-01":
        return f"Send `' OR '1'='1` to `{ref}` -> must be treated as a literal string, never altering SQL syntax."
    if fid == "F-AWS-03":
        return f"`aws iam get-role-policy` on `{ref}` shows no `*` Action/Resource statements."
    return "Re-run the audit (Retest now): this finding must no longer appear."


def fix_prompt(target: FixTarget, tool: str, base_url: str, fs: list[Finding], issue: str) -> str:
    where = []
    for f in fs:
        if f.location.file:
            where.append(f"{f.location.file}" + (f":{f.location.line}" if f.location.line else ""))
        elif f.location.url:
            where.append(f.location.url)
    rule_guidance = []
    seen_rules: set[str] = set()
    for f in fs:
        if f.rule_id not in seen_rules:
            seen_rules.add(f.rule_id)
            rule_guidance.append(f"[{f.rule_id}] {rule_step(f.rule_id, target.asset_ref)}")
    step = " ".join(rule_guidance) if rule_guidance else _STEPS[target.fix_id].format(ref=target.asset_ref)
    lines = [
        f"You are helping in {TOOLS[tool]}. Make the smallest change that fixes this issue.",
        f"Problem: {issue}",
        f"Where: {', '.join(sorted(set(where))) or target.asset_ref}",
        f"What to do: {step}",
    ]
    if target.fix_id == "F-RLS-01":
        cols = sorted({c for f in fs for c in f.evidence.columns})
        sql = rls_migration_sql(target.asset_ref, cols)
        if sql:
            lines.append("SQL migration to apply:\n" + sql.strip())
    lines.extend([
        f"Acceptance test: {_accept(target, base_url.rstrip('/'), fs)}",
        "Rules: do not print or log secret values; do not change unrelated files.",
    ])
    return "\n".join(lines)


def _label(node_id: str) -> str:
    kind, _, name = node_id.partition(":")
    if node_id == "internet":
        return "the public internet"
    if node_id == "route:/":
        return "your home page"
    return {"route": f"the route `{name}`", "bundle": "your public JavaScript",
            "secret": "a leaked key", "role": f"{name.replace('_', ' ')} access",
            "llm": f"your AI endpoint `{name}`", "repo": "your code repository",
            "aws_sg": f"the firewall group `{name}`"}.get(kind) or _pretty(node_id)


def path_sentence(nodes: list[str]) -> str:
    """Flatten a search path into one plain sentence (no graph vocabulary)."""
    if len(nodes) < 2:
        return "No route to your data was found."
    return "An attacker goes from " + " to ".join(_label(n) for n in nodes) + "."
