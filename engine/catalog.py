"""Loader for `rules/catalog.yaml`: per-rule ASVS/CWE, default severity, complexity, fix id.

`load_catalog()` validates strictly (duplicate rule ids, unknown CWE/fix/sensor, missing
rationale for null or divergent mappings) and returns a `Catalog` whose `.rules` plugs straight
into `engine.models.normalize(..., catalog=cat.rules)`.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .models import AssetType, RuleInfo

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "rules" / "catalog.yaml"

# Fix ids from build spec section 7. Extend when M4 adds fixes for XSS/SQLi/AWS-IAM.
KNOWN_FIX_IDS = frozenset({
    "F-RLS-01", "F-HDR-01", "F-RATE-01", "F-ENV-01", "F-SEC-01", "F-AUTH-01",
    "F-LLM-01", "F-CORS-01", "F-DEP-01", "F-AWS-01", "F-AWS-02",
    "F-XSS-01", "F-SQLI-01", "F-AWS-03",
})
CWE_VERIFIED_LEVELS = frozenset({"mitre-web", "asvs-csv", "knowledge"})


class CweEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str = Field(min_length=3)
    verified: str

    @model_validator(mode="after")
    def _level(self) -> CweEntry:
        if self.verified not in CWE_VERIFIED_LEVELS:
            raise ValueError(f"verified must be one of {sorted(CWE_VERIFIED_LEVELS)}")
        return self


class CatalogRule(RuleInfo):
    """A catalog entry. Narrows RuleInfo: severity and complexity are mandatory here."""
    id: str = Field(pattern=r"^[A-Z]+-\d{3}$")
    title: str = Field(min_length=5)
    sensor: str = Field(pattern=r"^S(10|[1-9])$")
    asset_type: AssetType
    default_severity: int = Field(ge=1, le=4)
    exploit_complexity: int = Field(ge=1, le=5)
    fix_id: str | None = Field(default=None, pattern=r"^F-[A-Z]+-\d{2}$")
    template_fix: bool = False
    notes: str | None = None

    @model_validator(mode="after")
    def _fix(self) -> CatalogRule:
        if self.fix_id is not None and self.fix_id not in KNOWN_FIX_IDS:
            raise ValueError(f"{self.id}: unknown fix_id {self.fix_id}")
        if self.template_fix and self.fix_id is None:
            raise ValueError(f"{self.id}: template_fix requires a fix_id")
        return self


@dataclass(frozen=True)
class Catalog:
    version: int
    asvs_version: str
    cwe: dict[str, CweEntry]
    rules: dict[str, CatalogRule]

    def has_template_fix(self, rule_id: str) -> bool:
        r = self.rules.get(rule_id)
        return bool(r and r.template_fix)

    def by_fix(self, fix_id: str) -> list[CatalogRule]:
        return [r for r in self.rules.values() if r.fix_id == fix_id]


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys (PyYAML silently keeps the last)."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def parse_catalog(text: str) -> Catalog:
    data = yaml.load(text, Loader=_UniqueKeyLoader)
    if not isinstance(data, dict):
        raise TypeError("catalog must be a mapping")
    extra = set(data) - {"version", "asvs_version", "cwe_registry", "rules"}
    if extra:
        raise ValueError(f"unknown top-level keys: {sorted(extra)}")
    cwe = {k: CweEntry(**v) for k, v in data["cwe_registry"].items()}
    rules: dict[str, CatalogRule] = {}
    for rid, body in data["rules"].items():
        rule = CatalogRule(id=rid, **body)
        if rule.cwe is not None and rule.cwe not in cwe:
            raise ValueError(f"{rid}: {rule.cwe} missing from cwe_registry")
        if (rule.cwe is None or rule.asvs is None) and not rule.notes:
            raise ValueError(f"{rid}: null cwe/asvs needs a `notes` explanation")
        rules[rid] = rule
    return Catalog(int(data["version"]), str(data["asvs_version"]), cwe, rules)


def load_catalog(path: str | Path | None = None) -> Catalog:
    return parse_catalog(Path(path or DEFAULT_PATH).read_text(encoding="utf-8"))
