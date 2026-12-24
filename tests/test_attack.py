"""MITRE ATT&CK mapping, coverage matrices and gap detection tests."""

from __future__ import annotations

from conftest import make_rule
from detection_toolkit.attack import AttackCatalog


def test_catalog_loads_tactics_and_techniques(catalog):
    assert len(catalog.tactics) >= 10
    assert len(catalog.techniques) >= 18
    assert catalog.tactic_name("TA0009") == "Collection"
    assert catalog.technique_name("T1059.001").endswith("PowerShell")


def test_rule_maps_technique_tags_to_tactics(catalog, rules):
    proc001 = next(r for r in rules if r.id == "PROC-001")
    assert proc001.technique_ids == ["T1059.001"]
    mapping = catalog.map_rule(proc001)
    assert mapping["mapped"] is True
    assert any(t["id"] == "T1059.001" for t in mapping["techniques"])
    assert "TA0002" in catalog.tactic_ids_for_rule(proc001)


def test_coverage_matrices_and_gaps(catalog, rules):
    cov = catalog.coverage(rules)
    assert cov["rule_count"] == len(rules)
    assert cov["mapped_rule_count"] == len(rules)
    assert cov["mapped_percentage"] == 100.0
    assert 0 < cov["covered_technique_count"] < cov["technique_count"]
    assert cov["uncovered_techniques"]
    assert {x["id"] for x in cov["uncovered_techniques"]} <= set(catalog.techniques)
    assert "TA0009" in cov["uncovered_tactics"]
    assert {row["category"] for row in cov["category_matrix"]} == {
        r.category for r in rules
    }
    assert any(row["id"] == "TA0010" and row["covered"] for row in cov["tactic_matrix"])


def test_unknown_technique_tag_flagged_in_coverage(catalog):
    rule = make_rule(tags=["attack.t9999"])
    cov = catalog.coverage([rule])
    assert cov["unknown_tags"] == [{"rule_id": "TEST-001", "tag": "attack.t9999"}]
    assert cov["mapped_rule_count"] == 0
    assert cov["rules_without_attack_tag"] == []


def test_rule_without_attack_tag_found_in_coverage(catalog):
    rule = make_rule(tags=["attack.ta0002"])
    cov = catalog.coverage([rule])
    assert cov["rules_without_attack_tag"] == ["TEST-001"]
