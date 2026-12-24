"""Sigma-style condition parser and event matcher tests."""

from __future__ import annotations

import pytest

from detection_toolkit.sigma_engine import (
    ConditionSyntaxError,
    evaluate_condition,
    evaluate_selector,
    parse_condition,
    validate_condition_ast,
)

EVENT = {
    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "CommandLine": "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
    "User": r"CORP\Alice",
    "EventID": 4625,
    "BytesSent": 55000000,
    "Status": None,
}


def test_equality_case_insensitive_and_wildcards():
    assert evaluate_selector({"User": r"corp\alice"}, EVENT)
    assert evaluate_selector({"Image|endswith": r"\powershell.exe"}, EVENT)
    assert evaluate_selector({"Image": r"C:\Windows\*\powershell.exe"}, EVENT)
    assert evaluate_selector({"Image": r"C:\Windows\????????\WindowsPowerShell\*"}, EVENT)
    assert not evaluate_selector({"Image": r"C:\Program Files\*"}, EVENT)
    assert evaluate_selector({"Status": None}, EVENT)


def test_list_in_and_comparison_modifiers():
    assert evaluate_selector({"EventID": [4624, 4625]}, EVENT)
    assert not evaluate_selector({"EventID": [4624, 4672]}, EVENT)
    assert evaluate_selector({"BytesSent|gte": 50000000}, EVENT)
    assert evaluate_selector({"BytesSent|gt": 1000}, EVENT)
    assert evaluate_selector({"BytesSent|lt": 60000000}, EVENT)
    assert not evaluate_selector({"BytesSent|lte": 1000}, EVENT)
    assert evaluate_selector({"CommandLine|contains": "encodedcommand"}, EVENT)
    assert evaluate_selector({"CommandLine|startswith": "powershell.exe -no"}, EVENT)


def test_keyword_list_selector():
    assert evaluate_selector(["missing-keyword", "*EncodedCommand*"], EVENT)
    assert not evaluate_selector(["not-present", "another-missing"], EVENT)


def test_boolean_conditions_and_parentheses():
    selectors = {
        "selection": {"Image|endswith": "\\powershell.exe"},
        "encoded": {"CommandLine|contains": "-enc"},
        "filter": {"User": r"CORP\automation"},
    }
    assert evaluate_condition("selection and encoded and not filter", selectors, EVENT)
    assert evaluate_condition("(selection or filter) and encoded", selectors, EVENT)
    assert not evaluate_condition("selection and filter", selectors, EVENT)
    assert not evaluate_condition("not (selection and encoded)", selectors, EVENT)


def test_of_them_and_wildcard_identifiers():
    selectors = {
        "selection_a": {"Image|endswith": "\\powershell.exe"},
        "selection_b": {"CommandLine|contains": "-enc"},
        "filter_c": {"User": r"CORP\Alice"},
    }
    assert evaluate_condition("1 of them", selectors, EVENT)
    assert evaluate_condition("all of them", selectors, EVENT)
    assert evaluate_condition("3 of them", selectors, EVENT)
    assert not evaluate_condition("4 of them", selectors, EVENT)
    assert evaluate_condition("1 of selection*", selectors, EVENT)
    assert evaluate_condition("2 of selection*", selectors, EVENT)
    assert not evaluate_condition("3 of selection*", selectors, EVENT)
    assert evaluate_condition("all of filter*", selectors, EVENT)


def test_parse_errors_are_structured():
    with pytest.raises(ConditionSyntaxError) as exc:
        parse_condition("selection and (")
    assert exc.value.code == "INVALID_CONDITION"
    with pytest.raises(ConditionSyntaxError):
        parse_condition("selection $ filter")
    ast = parse_condition("1 of unknown*")
    assert validate_condition_ast(ast, ["selection"], "1 of unknown*")


def test_validate_condition_ast_detects_missing_identifier():
    ast = parse_condition("selection and filter")
    errors = validate_condition_ast(ast, ["selection"], "selection and filter")
    assert any("filter" in err for err in errors)
