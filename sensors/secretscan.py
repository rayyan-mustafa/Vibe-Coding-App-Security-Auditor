"""Secret detection shared by S1 (repo) and S2 (bundle).

Three detectors, cheapest first: (1) JWTs, decoded for their `role` claim (service_role is
critical); (2) provider key prefixes (Stripe, AWS, GitHub, Slack, Google); (3) generic
high-entropy strings next to a secret-ish key name, gated by the Lab 14 perceptron so UUIDs,
hashes and integrity strings are not reported. Hits carry the raw value only in memory;
callers redact with `Evidence.from_secret`.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,200}")
PREFIX_RES = {
    "stripe": re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "slack": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    "google_api": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
}
GENERIC_RE = re.compile(
    r"""(?i)(?:secret|token|passw(?:or)?d|api[_-]?key|private[_-]?key|auth)[A-Za-z0-9_]*"?\s*[:=]\s*
        ["']([A-Za-z0-9_\-+/=.]{24,120})["']""", re.VERBOSE)
ENTROPY_MIN = 3.6


@dataclass(frozen=True)
class Hit:
    kind: str            # jwt | stripe | aws_access_key | ... | generic
    value: str           # RAW, in memory only
    role: str | None     # JWT role claim when decodable
    line: int


def decode_jwt_role(token: str) -> str | None:
    """Role claim of an (unverified) JWT payload, or None. The signature is NOT checked."""
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, IndexError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return role if isinstance(role, str) else None





def scan_text(text: str) -> list[Hit]:
    hits: list[Hit] = []
    seen: set[str] = set()

    def add(kind: str, value: str, role: str | None, pos: int) -> None:
        if value not in seen:
            seen.add(value)
            hits.append(Hit(kind, value, role, text.count("\n", 0, pos) + 1))

    for m in JWT_RE.finditer(text):
        add("jwt", m.group(0), decode_jwt_role(m.group(0)), m.start())
    for kind, rx in PREFIX_RES.items():
        for m in rx.finditer(text):
            add(kind, m.group(0), None, m.start())
    for m in GENERIC_RE.finditer(text):
        v = m.group(1)
        if v in seen or v.startswith("eyJ") or any(v in h.value for h in hits):
            continue
        if shannon_entropy(v) >= ENTROPY_MIN:
            add("generic", v, None, m.start(1))
    return hits
