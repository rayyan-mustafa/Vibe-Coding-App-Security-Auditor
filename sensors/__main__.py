"""`python -m sensors --dry-run`: run S1-S5 against the bundled demo target (no network)."""
from __future__ import annotations

import argparse
import sys

from engine.catalog import load_catalog

from .source import SensorSource


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sensors")
    ap.add_argument("--dry-run", action="store_true", required=True,
                    help="run against the bundled demo target; live scans go through the API "
                         "after ownership verification")
    ap.parse_args(argv)
    src = SensorSource.dry_run(load_catalog())
    fs = src.collect("https://demo.example", "a_dry",
                     {"verified": True, "repo_url": "https://demo.example/app.git"})
    for f in sorted(fs, key=lambda f: (-f.severity_raw, f.rule_id, f.asset.ref)):
        where = f.location.file or f.location.url or ""
        print(f"{f.rule_id:9} sev{f.severity_raw}  {f.asset.ref:34} {where}")
    print(f"\n{len(fs)} findings, {src.last_requests} requests, {len(src.last_errors)} errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
