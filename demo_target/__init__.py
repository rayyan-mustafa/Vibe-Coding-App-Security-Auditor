"""Deliberately vulnerable demo target (synthetic data only; spec sections 2, 11, 12).

`site.py`   a virtual deployed Next.js + Supabase app, served through an httpx MockTransport.
`repo.py`   materialises the app's source repo (with a git history) into a temp dir.
`PLANTED`   every flaw that was planted and the rule that must find it (>= 12, spec section 12).

Nothing here is a real credential: JWTs carry a fake signature and the provider-style keys are
random synthetic strings. The strings are built at runtime, so no secret-looking literal sits in
the repository (CI dogfooding scans this repo and must stay at zero critical findings).
"""
from __future__ import annotations

PLANTED: list[tuple[str, str, str]] = [
    # (rule_id, sensor, what was planted)
    ("BUN-001", "S2", "service_role JWT in the public bundle"),
    ("BUN-002", "S2", "Stripe-style secret key in the public bundle"),
    ("BUN-003", "S2", "anon JWT in the public bundle"),
    ("RLS-001", "S3", "profiles readable by anon (PII columns)"),
    ("RLS-001", "S3", "orders readable by anon"),
    ("HDR-001", "S5", "no Content-Security-Policy"),
    ("HDR-002", "S5", "no Strict-Transport-Security"),
    ("HDR-003", "S5", "no frame-ancestors / X-Frame-Options"),
    ("HDR-004", "S5", "no X-Content-Type-Options"),
    ("CORS-001", "S5", "reflects any Origin with credentials"),
    ("SEC-001", "S1", ".env with live-style secrets committed in the working tree"),
    ("SEC-002", "S1", "secret committed once, deleted later (git history only)"),
    ("RLS-002", "S4", "profiles and orders created in a migration without enabling RLS"),
    ("RLS-003", "S4", "payments has a permissive policy letting anon insert/update"),
    ("AUTH-002", "S4", "/api/admin route writes orders without an auth check"),
    ("AUTH-001", "S4", "/api/export route without an auth check"),
    ("CODE-001", "S4", "service_role used in a 'use client' module"),
    ("XSS-001", "S4", "dangerouslySetInnerHTML with user content"),
    ("SQLI-001", "S4", "SQL built by string concatenation"),
]

BASE_URL = "https://demo.example"
SUPABASE_URL = "https://demoproj123.supabase.co"
