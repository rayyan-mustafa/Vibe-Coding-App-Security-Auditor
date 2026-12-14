"""Safe clone of the target's repo (spec section 10): HTTPS only, SSRF-checked host, shallow,
no hooks, no submodules, no prompts, no redirects. The clone is only ever READ statically."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .ssrf import Resolver, SSRFError, resolve_public, split_url, system_resolver

DEPTH = 50   # enough history for SEC-002 (secret removed from the tree but still in git)


def clone_args(url: str, dest: Path, depth: int = DEPTH) -> list[str]:
    return ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false",
            "-c", "core.symlinks=false", "-c", "core.fsmonitor=false",
            "clone", "--quiet", "--depth", str(depth), "--no-tags", "--single-branch",
            "--no-recurse-submodules", "--", url, str(dest)]


def clone_repo(url: str, dest: Path, *, resolver: Resolver = system_resolver,
               timeout: int = 120) -> Path:
    p = split_url(url)
    if p.scheme != "https":
        raise SSRFError("only https repo URLs are cloned")
    resolve_public(p.hostname or "", resolver)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(dest.parent),
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_LFS_SKIP_SMUDGE": "1"}
    subprocess.run(clone_args(url, dest), check=True, capture_output=True, timeout=timeout,
                   env=env)
    return dest
