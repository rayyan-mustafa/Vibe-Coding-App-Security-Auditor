"""S1 repo secrets (spec section 5): working tree + git history of an already-cloned repo.

Built-in scanner (regex, JWT role decode, entropy + Lab 14 perceptron), plus `gitleaks` as an
extra detector when it is installed. A secret that is in history but not in the working tree is
SEC-002; one in the tree is SEC-001; an anon key is SEC-003 (informational). Static only.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from engine.models import Asset, Evidence, Location, RawFinding

from .base import SensorContext
from .secretscan import Hit, scan_text

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "__pycache__"}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
MAX_FILE = 1_000_000
MAX_FILES = 3000
HISTORY_COMMITS = 200
SAFE_GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat"]


def iter_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*")):
        if len(out) >= MAX_FILES:
            break
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or p.is_symlink() or not p.is_file():
            continue
        if p.name in SKIP_NAMES or p.stat().st_size > MAX_FILE:
            continue
        out.append(p)
    return out


def history_added(root: Path) -> list[tuple[str, str]]:
    """(file, added text) for every file touched in the last commits. Read-only `git log -p`."""
    try:
        r = subprocess.run([*SAFE_GIT, "-C", str(root), "log", "-p", "--all", "-U0", "--no-color",
                            "--no-ext-diff", f"--max-count={HISTORY_COMMITS}"],
                           capture_output=True, text=True, timeout=60, errors="replace",
                           check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    if r.returncode != 0:
        return []
    out: dict[str, list[str]] = {}
    cur = ""
    for line in r.stdout.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
        elif line.startswith("+") and not line.startswith("+++") and cur:
            out.setdefault(cur, []).append(line[1:])
    return [(f, "\n".join(ls)) for f, ls in out.items()]


def gitleaks_values(root: Path) -> list[tuple[str, Hit]]:
    """Extra detector: only used when the `gitleaks` binary exists. Never required."""
    exe = shutil.which("gitleaks")
    if not exe:
        return []
    try:
        r = subprocess.run([exe, "detect", "--source", str(root), "--no-banner", "--no-git",
                            "--report-format", "json", "--report-path", "/dev/stdout"],
                           capture_output=True, text=True, timeout=120, check=False)
        rows = json.loads(r.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    return [(str(x.get("File", "")), Hit("gitleaks", x["Secret"], None, int(x.get("StartLine", 1))))
            for x in rows if isinstance(x, dict) and x.get("Secret")]


def _ref(hit: Hit, ev: Evidence) -> str:
    short = (ev.secret_sha256 or "")[:8]
    return f"{hit.role}_key:{short}" if hit.role else f"{hit.kind}:{short}"


class RepoSecretsSensor:
    id = "S1"
    name = "repo_secrets"

    async def run(self, ctx: SensorContext) -> list[RawFinding]:
        root = ctx.repo_dir
        if root is None:
            ctx.notes.append("S1 skipped: no repository supplied")
            return []
        out: list[RawFinding] = []
        in_tree: set[str] = set()
        for f in iter_files(root):
            try:
                text = f.read_text(errors="ignore")
            except OSError:
                continue
            rel = f.relative_to(root).as_posix()
            hits = scan_text(text)
            for h in hits:
                if h.kind == "jwt" and h.role not in ("service_role", "anon"):
                    continue
                in_tree.add(h.value)
                ev = Evidence.from_secret(h.value, confirmed=True, details={
                    "kind": h.kind, "jwt_role": h.role, "repo_public": ctx.repo_public})
                if h.kind == "jwt" and h.role == "anon":
                    rule, title, conf = "SEC-003", "Supabase anon key committed in the repo", 0.9
                else:
                    rule, title, conf = "SEC-001", "Secret committed in the repository", 0.9
                out.append(RawFinding(
                    source="static.repo_secrets", rule_id=rule, title=title,
                    asset=Asset(type="secret", ref=_ref(h, ev)),
                    location=Location(file=rel, line=h.line), evidence=ev, confidence=conf))
        for gfile, h in gitleaks_values(root):          # optional second detector
            if h.value in in_tree:
                continue
            in_tree.add(h.value)
            ev = Evidence.from_secret(h.value, confirmed=True, details={
                "kind": "gitleaks", "repo_public": ctx.repo_public})
            gpath = Path(gfile).resolve().relative_to(root.resolve()).as_posix() \
                if gfile and Path(gfile).is_absolute() else gfile or None
            out.append(RawFinding(
                source="static.gitleaks", rule_id="SEC-001",
                title="Secret committed in the repository", asset=Asset(type="secret", ref=_ref(h, ev)),
                location=Location(file=gpath, line=h.line), evidence=ev, confidence=0.85))
        seen_hist: set[str] = set()
        for rel, added in history_added(root):
            for h in scan_text(added):
                if h.value in in_tree or h.value in seen_hist:
                    continue
                if h.kind == "jwt" and h.role not in ("service_role",):
                    continue          # anon keys are public by design
                seen_hist.add(h.value)
                ev = Evidence.from_secret(h.value, confirmed=True, details={
                    "kind": h.kind, "jwt_role": h.role, "repo_public": ctx.repo_public})
                out.append(RawFinding(
                    source="static.git_history", rule_id="SEC-002",
                    title="Secret exists in git history but not in the working tree",
                    asset=Asset(type="secret", ref=_ref(h, ev)),
                    location=Location(file=rel), evidence=ev, confidence=0.85))
        return out
