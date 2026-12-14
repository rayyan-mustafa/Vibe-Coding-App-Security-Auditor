"""Finding / RawFinding schema (spec section 4) and the normalizer (spec section 5).

Sensors emit `RawFinding`s: observations only, never severity. The normalizer turns them into
`Finding`s: stable id, dedupe (highest confidence wins), feature vector, ASVS/CWE from the rule
catalog. Zero web imports; numpy-free. Row contents and full secrets can never be stored.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .ml.common import ASSET_TYPES as ML_ASSET_TYPES

# ---------------------------------------------------------------- vocab

# Asset types a finding can attach to: graph node types (minus internet/crown_jewel) plus
# `header` and `dependency`, which have no graph node but are findings.
AssetType = Literal["route", "bundle", "secret", "role", "db_table", "llm_endpoint",
                    "aws_iam_role", "aws_bucket", "aws_sg", "aws_db", "header", "dependency"]

SEVERITY_LABELS = ["low", "medium", "high", "critical"]  # severity_raw 1..4 -> index + 1

# Asset type -> the 7-value vocabulary the trained ML models know (engine/ml/common.py).
# aws_* have no trained representation yet (stretch tier): data stores map to `db_table` and
# access/network objects to `route`. This is an APPROXIMATION; retrain with aws rows later.
_ML_KIND: dict[str, str] = {
    "db_table": "db_table", "route": "route", "bundle": "bundle", "secret": "secret",
    "header": "header", "llm_endpoint": "llm", "dependency": "dependency",
    "role": "route", "aws_bucket": "db_table", "aws_db": "db_table",
    "aws_sg": "route", "aws_iam_role": "route",
}

# Evidence `details` keys that would carry raw data; rejected outright (never store row
# contents or full secrets).
_FORBIDDEN_DETAIL_KEYS = frozenset({
    "row", "rows", "row_contents", "data", "body", "value", "values", "secret", "raw",
    "token", "password", "key", "api_key", "content",
})
_MAX_DETAIL_STR = 200


def _hexlen(s: str, n: int) -> bool:
    return len(s) == n and all(c in "0123456789abcdef" for c in s)


# ---------------------------------------------------------------- schema


class Asset(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    type: AssetType
    ref: str = Field(min_length=1)


class Location(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    url: str | None = None
    file: str | None = None
    line: int | None = Field(default=None, ge=1)


class Evidence(BaseModel):
    """Redacted evidence. Column names and booleans only; secrets as prefix + SHA-256."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    redacted: Literal[True] = True
    columns: list[str] = Field(default_factory=list)
    readable: bool | None = None
    writable: bool | None = None
    row_count_probe: int | None = Field(default=None, ge=0)
    secret_prefix: str | None = Field(default=None, max_length=4)
    secret_sha256: str | None = None
    confirmed: bool = False  # sensor directly observed the behaviour (vs inferred statically)
    details: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("secret_sha256")
    @classmethod
    def _sha(cls, v: str | None) -> str | None:
        if v is not None and not _hexlen(v, 64):
            raise ValueError("secret_sha256 must be 64 lowercase hex chars")
        return v

    @field_validator("details")
    @classmethod
    def _details(cls, v: dict) -> dict:
        for k, val in v.items():
            if k.lower() in _FORBIDDEN_DETAIL_KEYS:
                raise ValueError(f"evidence.details may not carry raw data (key {k!r})")
            if isinstance(val, str) and len(val) > _MAX_DETAIL_STR:
                raise ValueError(f"evidence.details[{k!r}] longer than {_MAX_DETAIL_STR} chars")
        return v

    @classmethod
    def from_secret(cls, secret: str, **kw: Any) -> Evidence:
        prefix, digest = redact_secret(secret)
        return cls(secret_prefix=prefix, secret_sha256=digest, **kw)


def redact_secret(secret: str) -> tuple[str, str]:
    """(first 4 chars, SHA-256 hex). The only form in which a secret may be stored."""
    return secret[:4], hashlib.sha256(secret.encode()).hexdigest()


class RawFinding(BaseModel):
    """Sensor output. No severity or features: `extra=forbid` makes a sensor that tries to
    decide severity fail validation."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    source: str = Field(min_length=1)          # e.g. "probe.supabase_rls"
    rule_id: str = Field(min_length=1)         # e.g. "RLS-001"
    title: str = Field(min_length=1)
    asset: Asset
    location: Location = Field(default_factory=Location)
    evidence: Evidence = Field(default_factory=Evidence)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    requires_auth: bool = False                # an unauthenticated probe reached it -> False


class Features(BaseModel):
    """Feature vector shared by the ML models (hours, severity). `has_template_fix` is added
    at prediction time from the fix catalog (see `Finding.ml_row`)."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    exposure: float = Field(ge=0.0, le=1.0)
    data_sensitivity: float = Field(ge=0.0, le=1.0)
    auth_required: int = Field(ge=0, le=1)
    exploit_complexity: int = Field(ge=1, le=5)
    evidence_confirmed: int = Field(ge=0, le=1)
    asset_type: str

    @field_validator("asset_type")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in ML_ASSET_TYPES:
            raise ValueError(f"asset_type must be one of {ML_ASSET_TYPES}")
        return v


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    id: str = Field(pattern=r"^f_[0-9a-f]{4,40}$")
    audit_id: str
    source: str
    rule_id: str
    title: str
    asset: Asset
    location: Location
    evidence: Evidence
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    asvs: str | None = Field(default=None, pattern=r"^V\d+\.\d+\.\d+$")
    confidence: float = Field(ge=0.0, le=1.0)
    severity_raw: int = Field(ge=1, le=4)
    features: Features
    # filled by later pipeline stages (DB columns, spec section 4)
    severity_pred: str | None = None
    cluster: int | None = None
    hours_pred: float | None = None
    state: Literal["open", "verified_fixed"] = "open"

    def ml_row(self, has_template_fix: bool = False) -> dict:
        """Row in the format `predict_hours` / `predict_severity` consume."""
        f = self.features
        return {"asset_type": f.asset_type, "exposure": f.exposure,
                "data_sensitivity": f.data_sensitivity, "auth_required": f.auth_required,
                "exploit_complexity": f.exploit_complexity,
                "evidence_confirmed": f.evidence_confirmed,
                "has_template_fix": int(has_template_fix)}


class RuleInfo(BaseModel):
    """The slice of `rules/catalog.yaml` the normalizer needs (catalog loader comes next)."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    asvs: str | None = Field(default=None, pattern=r"^V\d+\.\d+\.\d+$")
    default_severity: int | None = Field(default=None, ge=1, le=4)
    exploit_complexity: int | None = Field(default=None, ge=1, le=5)


# ---------------------------------------------------------------- normalizer


def _canon_url(url: str | None) -> str:
    if not url:
        return ""
    p = urlsplit(url.strip())
    path = p.path.rstrip("/")
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))


def _canon_file(file: str | None) -> str:
    if not file:
        return ""
    f = file.strip().replace("\\", "/")
    while f.startswith("./"):
        f = f[2:]
    return f


def stable_id(rule_id: str, asset_ref: str, location: Location) -> str:
    """`f_` + first 12 hex of sha1(rule_id + asset.ref + location), fields joined by the ASCII
    unit separator so concatenations cannot collide. URL/file are canonicalised first."""
    key = "\x1f".join([rule_id, asset_ref, _canon_url(location.url),
                       _canon_file(location.file),
                       "" if location.line is None else str(location.line)])
    return "f_" + hashlib.sha1(key.encode()).hexdigest()[:12]


def ml_asset_kind(asset_type: str) -> str:
    return _ML_KIND[asset_type]


# data_sensitivity keyword tiers (substring match on table name + column names, max wins).
_SENS_TIERS: list[tuple[float, tuple[str, ...]]] = [
    (1.0, ("password", "passwd", "secret", "token", "api_key", "apikey", "card", "cvv", "ssn",
           "iban", "payment", "billing", "stripe")),
    (0.9, ("email", "phone", "mobile", "address", "dob", "birth", "passport", "salary",
           "profile")),
    (0.7, ("order", "invoice", "customer", "user", "account", "ip_address")),
]
_SENS_TABLE_DEFAULT = 0.3
_SENS_BY_TYPE = {"route": 0.5, "bundle": 0.4, "header": 0.2, "dependency": 0.4,
                 "llm_endpoint": 0.6, "role": 0.5, "aws_bucket": 0.8, "aws_db": 0.8,
                 "aws_sg": 0.6, "aws_iam_role": 0.7}
_COMPLEXITY_BY_KIND = {"db_table": 1, "bundle": 1, "secret": 1, "header": 2, "route": 2,
                       "dependency": 3, "llm": 4}


def data_sensitivity(asset: Asset, evidence: Evidence) -> float:
    if asset.type in ("db_table", "aws_db", "aws_bucket"):
        text = " ".join([asset.ref.split(".")[-1], *evidence.columns]).lower()
        hits = [w for w, kws in _SENS_TIERS if any(k in text for k in kws)]
        return max(hits) if hits else (_SENS_TABLE_DEFAULT if asset.type == "db_table"
                                       else _SENS_BY_TYPE[asset.type])
    if asset.type == "secret":
        role = str(evidence.details.get("jwt_role", "")).lower()
        return {"service_role": 1.0, "anon": 0.4}.get(role, 0.8)
    return _SENS_BY_TYPE[asset.type]


def exposure(location: Location, requires_auth: bool) -> float:
    if location.url:
        return 0.6 if requires_auth else 1.0
    return 0.4 if location.file else 0.3  # repo-only findings need repo access first


def default_severity(f: Features) -> int:
    """Rule-default severity 1..4. Mirrors `scripts/gen_severity.rule_default` (a test pins
    the two together), so the tree's training labels and the fallback here agree."""
    s, e, a, cx = f.data_sensitivity, f.exposure, f.auth_required, f.exploit_complexity
    if s >= 0.7 and e >= 0.6 and a == 0:
        return 4
    if (s >= 0.5 and e >= 0.5) or (e >= 0.8 and cx <= 2):
        return 3
    if e >= 0.4 or s >= 0.4:
        return 2
    return 1


def build_features(raw: RawFinding, rule: RuleInfo | None = None) -> Features:
    kind = ml_asset_kind(raw.asset.type)
    cx = rule.exploit_complexity if rule and rule.exploit_complexity else _COMPLEXITY_BY_KIND[kind]
    return Features(
        exposure=exposure(raw.location, raw.requires_auth),
        data_sensitivity=data_sensitivity(raw.asset, raw.evidence),
        auth_required=int(raw.requires_auth),
        exploit_complexity=cx,
        evidence_confirmed=int(raw.evidence.confirmed),
        asset_type=kind,
    )


def normalize_one(raw: RawFinding, audit_id: str,
                  catalog: Mapping[str, RuleInfo] | None = None) -> Finding:
    rule = catalog.get(raw.rule_id) if catalog else None
    feats = build_features(raw, rule)
    sev = rule.default_severity if rule and rule.default_severity else default_severity(feats)
    return Finding(
        id=stable_id(raw.rule_id, raw.asset.ref, raw.location), audit_id=audit_id,
        source=raw.source, rule_id=raw.rule_id, title=raw.title, asset=raw.asset,
        location=raw.location, evidence=raw.evidence,
        cwe=rule.cwe if rule else None, asvs=rule.asvs if rule else None,
        confidence=raw.confidence, severity_raw=sev, features=feats)


def normalize(raws: Iterable[RawFinding], audit_id: str,
              catalog: Mapping[str, RuleInfo] | None = None) -> list[Finding]:
    """Normalize + dedupe. Same stable id -> keep the highest-confidence finding; ties break on
    (confirmed evidence first, then source name) so the result never depends on input order.
    Output is sorted by id."""
    best: dict[str, Finding] = {}
    for raw in raws:
        f = normalize_one(raw, audit_id, catalog)
        cur = best.get(f.id)
        if cur is None or _rank(f) > _rank(cur):
            best[f.id] = f
    return [best[k] for k in sorted(best)]


def _rank(f: Finding) -> tuple:
    # higher is better; source negated via sorted-string trick (smaller name wins ties)
    return (f.confidence, f.features.evidence_confirmed, _neg(f.source))


def _neg(s: str) -> tuple[int, ...]:
    return tuple(-ord(c) for c in s) + (1,)  # longer-prefix-safe: shorter name ranks higher
