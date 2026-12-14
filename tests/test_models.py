import hashlib
import importlib.util
import itertools
import json
import random
from pathlib import Path

import numpy as np
import pytest
from pydantic import ValidationError

from engine.core.linreg import predict_hours
LABELS = ["low", "medium", "high", "critical"]
from engine.models import (
    Asset,
    Evidence,
    Features,
    Finding,
    Location,
    RawFinding,
    RuleInfo,
    default_severity,
    ml_asset_kind,
    normalize,
    normalize_one,
    redact_secret,
    stable_id,
)

ROOT = Path(__file__).resolve().parents[1]


def raw(rule="RLS-001", ref="public.profiles", url="https://demo.example/rest/v1/profiles",
        conf=0.9, source="probe.supabase_rls", atype="db_table", **kw) -> RawFinding:
    ev = kw.pop("evidence", Evidence(columns=["id", "email", "phone"], readable=True,
                                     row_count_probe=1, confirmed=True))
    return RawFinding(source=source, rule_id=rule, title=f"{rule} {ref}",
                      asset=Asset(type=atype, ref=ref), location=Location(url=url),
                      evidence=ev, confidence=conf, **kw)


# ------------------------------------------------------------ stable id

def test_stable_id_format_and_value():
    loc = Location(url="https://demo.example/x", file=None, line=None)
    fid = stable_id("RLS-001", "public.profiles", loc)
    assert fid.startswith("f_") and len(fid) == 14
    key = "RLS-001\x1fpublic.profiles\x1fhttps://demo.example/x\x1f\x1f"
    assert fid == "f_" + hashlib.sha1(key.encode()).hexdigest()[:12]


def test_stable_id_changes_with_each_component():
    base = stable_id("R", "a", Location(url="https://x.io/p", file="f.ts", line=3))
    assert base != stable_id("R2", "a", Location(url="https://x.io/p", file="f.ts", line=3))
    assert base != stable_id("R", "b", Location(url="https://x.io/p", file="f.ts", line=3))
    assert base != stable_id("R", "a", Location(url="https://x.io/q", file="f.ts", line=3))
    assert base != stable_id("R", "a", Location(url="https://x.io/p", file="g.ts", line=3))
    assert base != stable_id("R", "a", Location(url="https://x.io/p", file="f.ts", line=4))


def test_stable_id_canonicalises_url_and_file():
    a = stable_id("R", "a", Location(url="HTTPS://Demo.Example/p/#frag", file="./src\\a.ts"))
    b = stable_id("R", "a", Location(url="https://demo.example/p", file="src/a.ts"))
    assert a == b


def test_stable_id_separator_prevents_concat_collision():
    assert stable_id("AB", "C", Location()) != stable_id("A", "BC", Location())


# ------------------------------------------------------------ dedupe

def test_dedupe_keeps_highest_confidence():
    lo = raw(conf=0.4, source="static.semgrep")
    hi = raw(conf=0.95, source="probe.supabase_rls")
    out = normalize([lo, hi], "a_01")
    assert len(out) == 1 and out[0].confidence == 0.95 and out[0].source == "probe.supabase_rls"


def test_dedupe_independent_of_input_order():
    items = [raw(conf=0.7, source="b.src"), raw(conf=0.7, source="a.src"),
             raw(conf=0.7, source="a.src", evidence=Evidence(columns=["email"])),
             raw(conf=0.2, source="z.src")]
    results = {json.dumps([f.model_dump(mode="json") for f in normalize(p, "a")], sort_keys=True)
               for p in itertools.permutations(items)}
    assert len(results) == 1


def test_dedupe_tiebreak_prefers_confirmed_then_source_name():
    unconf = raw(conf=0.7, source="a.src", evidence=Evidence(columns=["email"]))
    conf = raw(conf=0.7, source="b.src")
    assert normalize([unconf, conf], "a")[0].source == "b.src"  # confirmed beats name
    a, ab = raw(conf=0.7, source="a"), raw(conf=0.7, source="ab")
    assert normalize([ab, a], "x")[0].source == "a"


def test_distinct_findings_not_merged_and_sorted_by_id():
    items = [raw(ref=f"public.t{i}", url=f"https://d.io/rest/v1/t{i}") for i in range(5)]
    out = normalize(items, "a_01")
    assert len(out) == 5 and [f.id for f in out] == sorted(f.id for f in out)


# ------------------------------------------------------------ sensors never decide severity

@pytest.mark.parametrize("field", ["severity_raw", "severity", "features", "cwe", "id"])
def test_raw_finding_rejects_severity_and_derived_fields(field):
    base = {"source": "s", "rule_id": "R", "title": "t",
            "asset": {"type": "route", "ref": "/x"}, field: 3}
    with pytest.raises(ValidationError):
        RawFinding.model_validate(base)


# ------------------------------------------------------------ redaction guarantees

def test_redact_secret_prefix_and_hash():
    p, h = redact_secret("sk_live_ABCDEFGHIJ")
    assert p == "sk_l" and h == hashlib.sha256(b"sk_live_ABCDEFGHIJ").hexdigest()


def test_full_secret_never_serialised():
    secret = "eyJhbGciOiJIUzI1NiJ9.SUPERSECRETPAYLOAD.sig"
    ev = Evidence.from_secret(secret, details={"jwt_role": "service_role"})
    r = RawFinding(source="s", rule_id="SEC-1", title="t",
                   asset=Asset(type="secret", ref="bundle:main.js"), evidence=ev)
    f = normalize_one(r, "a")
    assert "SUPERSECRETPAYLOAD" not in f.model_dump_json()
    assert f.evidence.secret_prefix == "eyJh"


@pytest.mark.parametrize("bad", [
    {"secret_prefix": "12345"},
    {"secret_sha256": "abc"},
    {"secret_sha256": "G" * 64},
    {"details": {"rows": "x"}},
    {"details": {"Password": "x"}},
    {"details": {"note": "x" * 201}},
    {"redacted": False},
    {"row_contents": [{"id": 1}]},
])
def test_evidence_rejects_raw_data(bad):
    with pytest.raises(ValidationError):
        Evidence(**bad)


# ------------------------------------------------------------ features (demo-scenario values)

@pytest.mark.parametrize("ref,cols,expected", [
    ("public.profiles", ["id", "email", "phone"], 0.9),
    ("public.payments", ["id", "amount"], 1.0),
    ("public.orders", ["id", "total"], 0.7),
    ("public.widgets", ["id", "color"], 0.3),
])
def test_table_sensitivity(ref, cols, expected):
    f = normalize_one(raw(ref=ref, evidence=Evidence(columns=cols, confirmed=True)), "a")
    assert f.features.data_sensitivity == expected
    assert f.features.asset_type == "db_table"


def test_public_confirmed_table_features():
    f = normalize_one(raw(), "a_01")
    ft = f.features
    assert (ft.exposure, ft.auth_required, ft.exploit_complexity, ft.evidence_confirmed) == \
        (1.0, 0, 1, 1)
    assert f.severity_raw == 4  # sens .9, exposed, no auth -> critical by rule default


@pytest.mark.parametrize("role,expected", [("service_role", 1.0), ("anon", 0.4), (None, 0.8)])
def test_secret_sensitivity_from_jwt_role(role, expected):
    det = {"jwt_role": role} if role else {}
    r = RawFinding(source="s", rule_id="SEC", title="t",
                   asset=Asset(type="secret", ref="b"), location=Location(url="https://d.io/m.js"),
                   evidence=Evidence.from_secret("abcd1234", details=det))
    assert normalize_one(r, "a").features.data_sensitivity == expected


def test_exposure_levels():
    def f(**kw):
        return normalize_one(RawFinding(source="s", rule_id="R", title="t",
                                        asset=Asset(type="route", ref="/x"), **kw), "a")
    assert f(location=Location(url="https://d.io/x")).features.exposure == 1.0
    assert f(location=Location(url="https://d.io/x"), requires_auth=True).features.exposure == 0.6
    assert f(location=Location(file="a.ts", line=1)).features.exposure == 0.4
    assert f().features.exposure == 0.3


def test_ml_kind_mapping_covers_every_asset_type():
    from typing import get_args

    from engine.common import ASSET_TYPES
    from engine.models import AssetType
    for t in get_args(AssetType):
        assert ml_asset_kind(t) in ASSET_TYPES
    assert ml_asset_kind("llm_endpoint") == "llm"


# ------------------------------------------------------------ catalog

def test_catalog_attaches_cwe_asvs_severity_complexity():
    cat = {"RLS-001": RuleInfo(cwe="CWE-862", asvs="V4.1.1", default_severity=2,
                               exploit_complexity=3)}
    f = normalize_one(raw(), "a", cat)
    assert (f.cwe, f.asvs, f.severity_raw, f.features.exploit_complexity) == \
        ("CWE-862", "V4.1.1", 2, 3)
    g = normalize_one(raw(rule="UNKNOWN"), "a", cat)
    assert g.cwe is None and g.asvs is None


# ------------------------------------------------------------ contract / integration

SPEC_EXAMPLE = """{
  "id": "f_9c1e", "audit_id": "a_01", "source": "probe.supabase_rls", "rule_id": "RLS-001",
  "title": "Table 'profiles' readable by anon role",
  "asset": {"type": "db_table", "ref": "public.profiles"},
  "location": {"url": "https://demo.example/rest/v1/profiles", "file": null, "line": null},
  "evidence": {"redacted": true, "columns": ["id", "email", "phone"], "row_count_probe": 1},
  "cwe": "CWE-862", "asvs": "V4.1.1", "confidence": 0.95, "severity_raw": 3,
  "features": {"exposure": 1.0, "data_sensitivity": 0.9, "auth_required": 0,
               "exploit_complexity": 1, "evidence_confirmed": 1, "asset_type": "db_table"}
}"""


def test_spec_section4_example_validates():
    f = Finding.model_validate_json(SPEC_EXAMPLE)
    assert f.id == "f_9c1e" and f.state == "open" and f.severity_pred is None


def test_finding_json_round_trip():
    f = normalize_one(raw(), "a_01", {"RLS-001": RuleInfo(cwe="CWE-862", asvs="V4.1.1")})
    assert Finding.model_validate_json(f.model_dump_json()) == f


def test_finding_is_immutable_and_updatable_via_copy():
    f = normalize_one(raw(), "a")
    with pytest.raises(ValidationError):
        f.state = "verified_fixed"  # type: ignore[misc]
    g = f.model_copy(update={"hours_pred": 0.5, "state": "verified_fixed"})
    assert g.state == "verified_fixed" and f.state == "open"


@pytest.mark.parametrize("conf", [1.5, -0.1])
def test_confidence_range_enforced(conf):
    with pytest.raises(ValidationError):
        RawFinding(source="s", rule_id="R", title="t",
                   asset=Asset(type="route", ref="/"), confidence=conf)


def test_location_and_asset_validation():
    with pytest.raises(ValidationError):
        Location(line=0)
    with pytest.raises(ValidationError):
        Asset(type="nonsense", ref="x")  # type: ignore[arg-type]


def test_ml_row_feeds_trained_models():
    fs = normalize([raw(), raw(ref="public.orders", url="https://d.io/rest/v1/orders"),
                    raw(rule="HDR-001", ref="https://d.io", atype="header", url="https://d.io",
                        evidence=Evidence())], "a_01")
    rows = [f.ml_row(has_template_fix=True) for f in fs]
    hours = predict_hours(rows, ROOT / "models/linreg/v1")
    assert hours.shape == (3,) and np.isfinite(hours).all() and (hours > 0).all()
    assert rows[0]["has_template_fix"] == 1
    assert fs[0].ml_row()["has_template_fix"] == 0
