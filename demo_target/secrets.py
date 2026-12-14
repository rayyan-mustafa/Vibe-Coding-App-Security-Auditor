"""Synthetic credentials for the demo target, built at runtime (see package docstring)."""
from __future__ import annotations

import base64
import hashlib
import json


def _b64(d: dict | bytes) -> str:
    raw = d if isinstance(d, bytes) else json.dumps(d, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_jwt(role: str, ref: str = "demoproj123") -> str:
    """A well-formed but UNSIGNED-LOOKING JWT: header.payload.fake-signature (not valid anywhere)."""
    head = _b64({"alg": "HS256", "typ": "JWT"})
    body = _b64({"iss": "supabase", "ref": ref, "role": role, "iat": 1700000000, "exp": 2000000000})
    return f"{head}.{body}.{_b64(hashlib.sha256(('demo-' + role).encode()).digest())}"


def stripe_like() -> str:
    return "sk_" + "test_" + hashlib.sha256(b"demo-stripe").hexdigest()[:24].replace("0", "A")


def history_secret() -> str:
    return "sk_" + "live_" + hashlib.sha256(b"demo-history").hexdigest()[:24].replace("0", "B")
