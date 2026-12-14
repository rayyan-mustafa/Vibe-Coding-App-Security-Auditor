import json
from pathlib import Path

import pytest

from engine.catalog import (
    DEFAULT_PATH,
    KNOWN_FIX_IDS,
    Catalog,
    load_catalog,
    parse_catalog,
)
from engine.core.linreg import predict_hours
from engine.models import Asset, Evidence, Location, RawFinding, normalize, normalize_one

ROOT = Path(__file__).resolve().parents[1]
TEXT = DEFAULT_PATH.read_text(encoding="utf-8")
SUBSET = json.loads((ROOT / "rules/asvs_4.0.3_subset.json").read_text(encoding="utf-8"))
REQS = SUBSET["requirements"]


@pytest.fixture(scope="module")
def cat() -> Catalog:
    return load_catalog()


def mutate(old: str, new: str) -> str:
    assert TEXT.count(old) >= 1, old
    return TEXT.replace(old, new, 1)


# ------------------------------------------------------------ shape

def test_loads_and_has_expected_size(cat):
    assert cat.asvs_version == "4.0.3" and cat.version == 1
    assert len(cat.rules) >= 25
    assert {"RLS-001", "BUN-001", "SEC-001", "AUTH-001", "HDR-001", "CORS-001", "RATE-001",
            "DEP-001", "LLM-001", "AWS-001"} <= set(cat.rules)


def test_rule_ids_cover_every_sensor_with_findings(cat):
    sensors = {r.sensor for r in cat.rules.values()}
    assert {"S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"} <= sensors


def test_every_known_fix_is_used_by_some_rule(cat):
    used = {r.fix_id for r in cat.rules.values() if r.fix_id}
    assert used == KNOWN_FIX_IDS


def test_template_fixes_only_on_must_should_tier_fixes(cat):
    # build spec section 7: PR templates are MUST/SHOULD only for RLS, headers, secrets
    assert {r.fix_id for r in cat.rules.values() if r.template_fix} == \
        {"F-RLS-01", "F-HDR-01", "F-SEC-01", "F-RATE-01", "F-ENV-01"}


def test_helpers(cat):
    assert cat.has_template_fix("RLS-001") and not cat.has_template_fix("AUTH-001")
    assert not cat.has_template_fix("NOPE-999")
    assert {r.id for r in cat.by_fix("F-HDR-01")} == {"HDR-001", "HDR-002", "HDR-003", "HDR-004"}


# ------------------------------------------------------------ ASVS 4.0.3 verification (offline)

def test_vendored_subset_is_official_asvs_403():
    assert SUBSET["version"] == "4.0.3" and "OWASP/ASVS/v4.0.3" in SUBSET["source"]
    assert "CC BY-SA" in SUBSET["license"]
    for rid, r in REQS.items():
        assert rid.startswith("V") and r["text"].startswith("Verify"), rid
        assert r["cwe"] is None or r["cwe"].startswith("CWE-")


def test_every_catalog_asvs_id_exists_in_official_standard(cat):
    for r in cat.rules.values():
        if r.asvs:
            assert r.asvs in REQS, f"{r.id}: {r.asvs} not in ASVS 4.0.3"


def test_subset_has_no_stale_entries(cat):
    assert set(REQS) == {r.asvs for r in cat.rules.values() if r.asvs}


def test_cwe_differing_from_asvs_mapping_is_explained(cat):
    """ASVS maps its own CWE to each requirement. Where the finding's CWE differs, the notes
    must name the ASVS-mapped CWE so the divergence is deliberate and reviewable."""
    divergent = 0
    for r in cat.rules.values():
        if r.asvs and r.cwe and REQS[r.asvs]["cwe"] != r.cwe:
            divergent += 1
            asvs_cwe = REQS[r.asvs]["cwe"]
            assert r.notes and asvs_cwe in r.notes, f"{r.id}: explain {asvs_cwe} vs {r.cwe}"
    assert divergent >= 5  # the guard actually bites


def test_null_mappings_are_explained(cat):
    for r in cat.rules.values():
        if r.cwe is None or r.asvs is None:
            assert r.notes and len(r.notes) > 20, r.id


def test_llm_and_cloud_rules_have_no_fabricated_asvs(cat):
    for rid in ("LLM-001", "LLM-002", "LLM-003", "AWS-001", "AWS-002", "AWS-003"):
        assert cat.rules[rid].asvs is None


# ------------------------------------------------------------ CWE registry

def test_every_rule_cwe_is_registered_and_registry_has_no_unused(cat):
    used = {r.cwe for r in cat.rules.values() if r.cwe}
    assert used == set(cat.cwe)


def test_cwe_provenance_levels_present(cat):
    levels = {e.verified for e in cat.cwe.values()}
    assert levels <= {"mitre-web", "asvs-csv", "knowledge"}
    assert {c for c, e in cat.cwe.items() if e.verified == "mitre-web"} >= \
        {"CWE-1427", "CWE-1395", "CWE-942", "CWE-732"}


def test_asvs_csv_verified_cwes_appear_in_asvs_mapping(cat):
    asvs_cwes = {r["cwe"] for r in REQS.values()}
    for cwe, e in cat.cwe.items():
        if e.verified == "asvs-csv" and cwe not in asvs_cwes:
            # allowed only if it is one of the ids confirmed in the full CSV during vendoring
            assert cwe in {"CWE-79", "CWE-89", "CWE-116", "CWE-307", "CWE-523", "CWE-770",
                           "CWE-798", "CWE-1021"}


# ------------------------------------------------------------ strict validation (negative)

def test_duplicate_rule_id_rejected():
    dup = TEXT + ("\n  RLS-001:\n    title: duplicate rule entry\n    sensor: S3\n"
                  "    asset_type: db_table\n    cwe: CWE-862\n    asvs: V4.1.1\n"
                  "    default_severity: 3\n    exploit_complexity: 1\n")
    with pytest.raises(ValueError, match="duplicate key 'RLS-001'"):
        parse_catalog(dup)


@pytest.mark.parametrize("old,new,err", [
    ("fix_id: F-RLS-01\n    template_fix: true\n    notes: \"ASVS maps V4.1.1 to CWE-602 (client",
     "fix_id: F-NOPE-01\n    template_fix: true\n    notes: \"ASVS maps V4.1.1 to CWE-602 (client",
     "unknown fix_id"),
    ("sensor: S3", "sensor: S99", "String should match"),
    ("default_severity: 3\n    exploit_complexity: 1\n    fix_id: F-RLS-01",
     "default_severity: 9\n    exploit_complexity: 1\n    fix_id: F-RLS-01", "less than or equal"),
    ("  CWE-862:  {name: \"Missing Authorization\", verified: knowledge}\n", "",
     "missing from cwe_registry"),
    ("verified: knowledge}\n  CWE-269", "verified: trust-me}\n  CWE-269", "verified must be"),
    ("asset_type: db_table", "asset_type: spreadsheet", "Input should be"),
])
def test_invalid_catalogs_rejected(old, new, err):
    with pytest.raises(Exception, match=err):
        parse_catalog(mutate(old, new))


def test_template_fix_without_fix_id_rejected():
    bad = mutate("fix_id: null\n    template_fix: false\n    notes: \"Informational: the anon key "
                 "is public by design and only",
                 "fix_id: null\n    template_fix: true\n    notes: \"Informational: the anon key "
                 "is public by design and only")
    with pytest.raises(Exception, match="template_fix requires a fix_id"):
        parse_catalog(bad)


def test_null_mapping_without_notes_rejected():
    bad = mutate("    notes: \"A capability, not a weakness by itself (it amplifies LLM-001); no CWE "
                 "and no ASVS 4.0.3 requirement apply.\"", "    notes: null")
    with pytest.raises(ValueError, match="needs a `notes`"):
        parse_catalog(bad)


def test_unknown_top_level_key_rejected():
    with pytest.raises(ValueError, match="unknown top-level keys"):
        parse_catalog(TEXT + "\nextra_section: {}\n")


# ------------------------------------------------------------ integration with the normalizer

def test_spec_example_reproduced_through_catalog(cat):
    """Build spec section 4 example: RLS-001 on public.profiles -> CWE-862, V4.1.1, severity 3."""
    raw = RawFinding(
        source="probe.supabase_rls", rule_id="RLS-001", title="Table 'profiles' readable by anon",
        asset=Asset(type="db_table", ref="public.profiles"),
        location=Location(url="https://demo.example/rest/v1/profiles"),
        evidence=Evidence(columns=["id", "email", "phone"], row_count_probe=1, confirmed=True),
        confidence=0.95)
    f = normalize_one(raw, "a_01", cat.rules)
    assert (f.cwe, f.asvs, f.severity_raw) == ("CWE-862", "V4.1.1", 3)
    assert (f.features.exposure, f.features.data_sensitivity, f.features.auth_required,
            f.features.exploit_complexity, f.features.evidence_confirmed,
            f.features.asset_type) == (1.0, 0.9, 0, 1, 1, "db_table")


def test_catalog_overrides_default_severity_and_complexity(cat):
    raw = RawFinding(source="s", rule_id="LLM-001", title="llm injection",
                     asset=Asset(type="llm_endpoint", ref="/api/chat"),
                     location=Location(url="https://d.io/api/chat"))
    f = normalize_one(raw, "a", cat.rules)
    assert f.severity_raw == 3 and f.features.exploit_complexity == 4
    assert f.cwe == "CWE-1427" and f.asvs is None
    assert f.features.asset_type == "llm"


def test_catalog_template_flag_flows_into_hours_model(cat):
    raws = [RawFinding(source="s", rule_id=rid, title="t", asset=Asset(type="db_table", ref=ref),
                       location=Location(url=f"https://d.io/{ref}"),
                       evidence=Evidence(columns=["email"], confirmed=True))
            for rid, ref in (("RLS-001", "public.a"), ("RLS-002", "public.b"))]
    fs = normalize(raws, "a_01", cat.rules)
    rows = [f.ml_row(cat.has_template_fix(f.rule_id)) for f in fs]
    assert all(r["has_template_fix"] == 1 for r in rows)
    assert predict_hours(rows, ROOT / "models/linreg/v1").shape == (2,)


def test_non_mapping_document_rejected():
    with pytest.raises(TypeError, match="must be a mapping"):
        parse_catalog("- just\n- a list\n")
