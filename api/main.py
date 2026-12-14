"""ASGI entry point: `uvicorn api.main:app`.
SENSORS=live    real sensors, DNS/.well-known ownership check, SSRF guard
SENSORS=dry_run sensors against the bundled demo target (no network)
anything else   fixture data (default)"""
import os

from .app import create_app

_mode = os.getenv("SENSORS", "fixture")
if _mode in ("live", "dry_run"):
    from .live import build_live_app
    app = build_live_app(mode=_mode)
else:
    app = create_app()
