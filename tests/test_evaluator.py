"""Evaluation metrics, false-positive analysis and manifest integrity tests."""

from __future__ import annotations

from dataclasses import replace

import pytest

from detection_toolkit.errors import DatasetError
from detection_toolkit.evaluator import dataset_integrity_checks, evaluate_rules
from detection_toolkit.models import ExpectationManifest


def test_aggregate_metrics_are_computed_from_real_evaluation(rules, events, manifest, catalog):
    report = evaluate_rules(rules, events, manifest, catalog=catalog)
    assert report.total_events == len(events) == 78
    assert report.benign_events == 45
    assert report.malicious_events == 33
    m = report.totals
    assert (m.tp, m.fp, m.fn, m.tn) == (24, 4, 8, 156)
    assert round(m.precision, 4) == round(24 / 28, 4)
    assert round(m.recall, 4) == round(24 / 32, 4)
    assert round(m.accuracy, 4) == round(180 / 192, 4)
    assert m.f1 > 0.7


def test_per_rule_false_positive_and_false_negative(rules, events, manifest):
    proc001 = next(r for r in rules if r.id == "PROC-001")
    report = evaluate_rules([proc001], events, manifest)
    ev = report.rules[0]
    assert (ev.metrics.tp, ev.metrics.fp, ev.metrics.fn) == (1, 1, 1)
    assert ev.unexpected_matches == ["W-PROC-015"]
    assert ev.missed_expected_ids == ["W-PROC-004"]
    assert ev.false_positive_events[0]["label"] == "benign"
    assert round(ev.metrics.precision, 4) == 0.5
    assert round(ev.metrics.recall, 4) == 0.5
    assert round(ev.metrics.accuracy, 4) == 0.875


def test_metrics_change_when_expectation_manifest_changes(rules, events, manifest):
    baseline = evaluate_rules(rules, events, manifest).totals
    extra = replace(
        manifest,
        expected_matches={**manifest.expected_matches, "PROC-001": ["W-PROC-002", "W-PROC-004", "W-PROC-015"]},
    )
    modified = evaluate_rules(rules, events, extra).totals
    assert modified.tp == baseline.tp + 1
    assert modified.fp == baseline.fp - 1
    assert modified.precision > baseline.precision


def test_controlled_benign_dataset_false_positive_rate(rules, events):
    benign_only = [e for e in events if e.label == "benign"]
    empty_manifest = ExpectationManifest(version=1, description="none", expected_matches={})
    report = evaluate_rules(rules, benign_only, empty_manifest)
    assert report.totals.tp == 0
    assert report.totals.fn == 0
    assert report.totals.fp == 4
    assert report.totals.precision == 0.0


def test_manifest_integrity_checks(rules, events, manifest):
    checks = dataset_integrity_checks(rules, events, manifest)
    assert checks["benign_expectations"] == []
    assert checks["logsource_mismatches"] == []


def test_unknown_event_id_in_manifest_raises(settings):
    from detection_toolkit.datasets import load_expectations

    with pytest.raises(DatasetError) as exc:
        load_expectations(settings, known_event_ids={"W-PROC-002"})
    assert exc.value.code == "MANIFEST_UNKNOWN_EVENT"
