"""MITRE ATT&CK mapping, coverage matrices and detection-gap analysis (offline catalog)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import LoaderError
from .loader import load_json
from .models import ATTACK_TECHNIQUE_TAG_PREFIX, DetectionRule


@dataclass
class AttackCatalog:
    version: str
    source: str
    tactics: dict[str, dict[str, Any]]
    techniques: dict[str, dict[str, Any]]
    path: str = "config/attack_catalog.json"

    @classmethod
    def from_file(cls, path: Any, max_bytes: int) -> "AttackCatalog":
        data = load_json(path, max_bytes, label="ATT&CK catalog")
        if not isinstance(data, dict):
            raise LoaderError("ATT&CK catalog root must be an object", code="CATALOG_ERROR")
        tactics = data.get("tactics")
        techniques = data.get("techniques")
        if not isinstance(tactics, list) or not isinstance(techniques, list):
            raise LoaderError(
                "ATT&CK catalog requires 'tactics' and 'techniques' lists", code="CATALOG_ERROR"
            )
        tactic_map: dict[str, dict[str, Any]] = {}
        for item in tactics:
            if not isinstance(item, dict) or not item.get("id") or not item.get("name"):
                raise LoaderError("Invalid tactic entry in ATT&CK catalog", code="CATALOG_ERROR")
            tactic_map[str(item["id"]).upper()] = item
        technique_map: dict[str, dict[str, Any]] = {}
        for item in techniques:
            if (
                not isinstance(item, dict)
                or not item.get("id")
                or not item.get("name")
                or not isinstance(item.get("tactic_ids"), list)
            ):
                raise LoaderError("Invalid technique entry in ATT&CK catalog", code="CATALOG_ERROR")
            technique_map[str(item["id"]).upper()] = item
        return cls(
            version=str(data.get("version", "unknown")),
            source=str(data.get("source", "")),
            tactics=tactic_map,
            techniques=technique_map,
            path=str(path),
        )

    def tactic_name(self, tactic_id: str) -> str:
        entry = self.tactics.get(tactic_id.upper())
        return entry["name"] if entry else tactic_id

    def technique_name(self, technique_id: str) -> str:
        entry = self.techniques.get(technique_id.upper())
        return entry["name"] if entry else technique_id

    def tactic_ids_for_rule(self, rule: DetectionRule) -> list[str]:
        ids = set(rule.tactic_ids)
        for tech_id in rule.technique_ids:
            entry = self.techniques.get(tech_id)
            if entry:
                ids.update(str(t).upper() for t in entry["tactic_ids"])
        return sorted(ids)

    def map_rule(self, rule: DetectionRule) -> dict[str, Any]:
        tactics = self.tactic_ids_for_rule(rule)
        unknown_tech = [t for t in rule.technique_ids if t not in self.techniques]
        unknown_tactics = [t for t in rule.tactic_ids if t not in self.tactics]
        return {
            "rule_id": rule.id,
            "techniques": [
                {"id": t, "name": self.technique_name(t)} for t in rule.technique_ids
            ],
            "tactics": [{"id": t, "name": self.tactic_name(t)} for t in tactics],
            "unknown_technique_tags": unknown_tech,
            "unknown_tactic_tags": unknown_tactics,
            "mapped": bool(rule.technique_ids) and not unknown_tech,
        }

    def coverage(self, rules: list[DetectionRule]) -> dict[str, Any]:
        tactic_rules: dict[str, list[str]] = {tid: [] for tid in self.tactics}
        tech_rules: dict[str, list[str]] = {tid: [] for tid in self.techniques}
        category_tactics: dict[str, dict[str, int]] = {}
        rules_without_attack_tag: list[str] = []
        unknown_tags: list[dict[str, str]] = []

        for rule in rules:
            tactic_ids = self.tactic_ids_for_rule(rule)
            category_tactics.setdefault(rule.category, {})
            for tid in tactic_ids:
                category_tactics[rule.category][tid] = (
                    category_tactics[rule.category].get(tid, 0) + 1
                )
                tactic_rules.setdefault(tid, []).append(rule.id)
            for tech_id in rule.technique_ids:
                if tech_id not in self.techniques:
                    unknown_tags.append(
                        {"rule_id": rule.id, "tag": f"attack.{tech_id.lower()}"}
                    )
                else:
                    tech_rules[tech_id].append(rule.id)
            if not rule.technique_ids:
                rules_without_attack_tag.append(rule.id)

        covered_techniques = [
            {
                "id": tid,
                "name": item["name"],
                "tactic_ids": item["tactic_ids"],
                "rule_ids": sorted(set(tech_rules[tid])),
            }
            for tid, item in sorted(self.techniques.items())
            if tech_rules[tid]
        ]
        uncovered_techniques = [
            {
                "id": tid,
                "name": item["name"],
                "tactic_ids": item["tactic_ids"],
                "tactics": [self.tactic_name(t) for t in item["tactic_ids"]],
            }
            for tid, item in sorted(self.techniques.items())
            if not tech_rules[tid]
        ]
        tactic_matrix = [
            {
                "id": tid,
                "name": item["name"],
                "technique_count": sum(
                    1 for tech in self.techniques.values() if tid in tech["tactic_ids"]
                ),
                "covered_technique_count": sum(
                    1
                    for tech_id, tech in self.techniques.items()
                    if tid in tech["tactic_ids"] and tech_rules[tech_id]
                ),
                "rule_ids": sorted(set(tactic_rules.get(tid, []))),
                "covered": bool(tactic_rules.get(tid)),
            }
            for tid, item in sorted(self.tactics.items())
        ]
        uncovered_tactics = [t["id"] for t in tactic_matrix if not t["covered"]]
        category_matrix = [
            {
                "category": category,
                "rule_count": sum(1 for r in rules if r.category == category),
                "tactics": {tid: count for tid, count in sorted(counts.items())},
                "technique_ids": sorted(
                    {
                        tech_id
                        for r in rules
                        if r.category == category
                        for tech_id in r.technique_ids
                        if tech_id in self.techniques
                    }
                ),
            }
            for category, counts in sorted(category_tactics.items())
        ]
        mapped_count = sum(
            1 for r in rules if r.technique_ids and not any(
                t not in self.techniques for t in r.technique_ids
            )
        )
        return {
            "catalog_version": self.version,
            "catalog_source": self.source,
            "rule_count": len(rules),
            "mapped_rule_count": mapped_count,
            "mapped_percentage": round(100 * mapped_count / len(rules), 2) if rules else 0.0,
            "technique_count": len(self.techniques),
            "covered_technique_count": len(covered_techniques),
            "technique_coverage_percentage": (
                round(100 * len(covered_techniques) / len(self.techniques), 2)
                if self.techniques
                else 0.0
            ),
            "tactic_count": len(self.tactics),
            "covered_tactic_count": len(self.tactics) - len(uncovered_tactics),
            "tactic_matrix": tactic_matrix,
            "category_matrix": category_matrix,
            "covered_techniques": covered_techniques,
            "uncovered_techniques": uncovered_techniques,
            "uncovered_tactics": uncovered_tactics,
            "rules_without_attack_tag": rules_without_attack_tag,
            "unknown_tags": unknown_tags,
            "rule_mappings": [self.map_rule(r) for r in rules],
        }


@dataclass
class CoverageSummary:
    data: dict[str, Any] = field(default_factory=dict)
