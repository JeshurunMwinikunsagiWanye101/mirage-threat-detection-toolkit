"""Rule schema, metadata, condition, field and path-safety validation tests."""

from __future__ import annotations

import pytest

from conftest import make_rule
from detection_toolkit.errors import LoaderError
from detection_toolkit.loader import load_yaml_mapping, resolve_within_root
from detection_toolkit.validator import validate_library, validate_rule


def test_bundled_library_valid(rules, events, catalog):
    result = validate_library(rules, events=events, catalog=catalog)
    assert result.valid, result.to_dict()
    assert result.total_errors == 0
    assert result.total_warnings == 0
    assert result.results


def test_required_metadata_and_categories(rules):
    assert len(rules) >= 12
    assert {r.category for r in rules} == {
        "authentication", "process", "persistence", "network", "exfiltration"
    }
    for rule in rules:
        assert rule.title and rule.description and rule.author and rule.id
        assert rule.status and rule.level
        assert rule.falsepositives and rule.fields and rule.references


@pytest.mark.parametrize("missing", ["title", "id", "status", "level", "description", "author", "references", "tags", "logsource", "detection", "falsepositives", "fields"])
def test_missing_required_metadata_reported(missing, events, catalog):
    rebuilt = make_rule(**{missing: None})
    result = validate_rule(rebuilt, events=events, catalog=catalog)
    assert not result.valid
    assert any(i.code == "MISSING_METADATA" and missing in i.field for i in result.errors())


@pytest.mark.parametrize("level", ["severe", "HIGH", "", "info"])
def test_invalid_level(level):
    result = validate_rule(make_rule(level=level))
    assert any(i.code in {"INVALID_LEVEL", "EMPTY_METADATA"} for i in result.errors())


@pytest.mark.parametrize("status", ["approved", "LIVE", ""])
def test_invalid_status(status):
    result = validate_rule(make_rule(status=status))
    assert any(i.code in {"INVALID_STATUS", "EMPTY_METADATA"} for i in result.errors())


@pytest.mark.parametrize(
    "condition,code",
    [
        ("selection and", "INVALID_CONDITION"),
        ("selection and missing_selector", "BROKEN_FIELD_REFERENCE"),
        ("", "MISSING_CONDITION"),
        ("(selection", "INVALID_CONDITION"),
        ("2 of them", "INVALID_CONDITION"),
        ("selection || filter", "INVALID_CONDITION"),
    ],
)
def test_invalid_conditions_reported(condition, code):
    rule = make_rule(detection={"selection": {"Image|endswith": "\\cmd.exe"}, "condition": condition})
    result = validate_rule(rule)
    assert any(i.code == code for i in result.errors()), result.to_dict()


def test_broken_field_reference_against_dataset_vocabulary(events):
    rule = make_rule(detection={"selection": {"NonExistentField": "value"}, "condition": "selection"})
    result = validate_rule(rule, events=events)
    assert any(i.code == "BROKEN_FIELD_REFERENCE" for i in result.errors())


def test_unknown_field_modifier_rejected():
    rule = make_rule(detection={"selection": {"Image|regex": ".*"}, "condition": "selection"})
    result = validate_rule(rule)
    assert any(i.code == "INVALID_MODIFIER" for i in result.errors())


def test_missing_attack_tag_rejected():
    rule = make_rule(tags=["attack.ta0002"])
    result = validate_rule(rule)
    assert any(i.code == "MISSING_ATTACK_TAG" for i in result.errors())


def test_duplicate_rule_ids_detected(rules):
    dup = make_rule(rule_id=rules[0].id)
    result = validate_library([rules[0], dup])
    assert result.total_errors >= 2
    assert all(any(i.code == "DUPLICATE_RULE_ID" for i in r.errors()) for r in result.results)


def test_yaml_safe_load_and_parse_error(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("title: [unclosed\n", encoding="utf-8")
    with pytest.raises(LoaderError) as exc:
        load_yaml_mapping(bad, 2 * 1024 * 1024)
    assert exc.value.code == "YAML_PARSE_ERROR"


def test_yaml_safe_load_blocks_python_tags(tmp_path):
    evil = tmp_path / "evil.yml"
    evil.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(LoaderError) as exc:
        load_yaml_mapping(evil, 2 * 1024 * 1024)
    assert exc.value.code == "YAML_PARSE_ERROR"


def test_path_traversal_rejected(settings):
    with pytest.raises(LoaderError) as exc:
        resolve_within_root("../../outside.yml", settings.root, label="rule file")
    assert exc.value.code == "PATH_ESCAPE"
