"""Rule execution and expectation-based TP/FP/FN/TN evaluation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .attack import AttackCatalog
from .datasets import events_for_rule
from .models import (
    DetectionRule,
    Event,
    EvaluationReport,
    ExpectationManifest,
    RuleEvaluation,
    RuleMetrics,
)
from .sigma_engine import evaluate_ast, parse_condition, validate_condition_ast


def evaluate_rules(
    rules: list[DetectionRule],
    events: list[Event],
    manifest: ExpectationManifest,
    *,
    catalog: AttackCatalog | None = None,
    dataset_files: list[str] | None = None,
    case_sensitive: bool = False,
) -> EvaluationReport:
    """Execute every rule on compatible events and score matches against expectations."""
    evaluations: list[RuleEvaluation] = []
    event_by_id = {event.event_id: event for event in events}

    for rule in rules:
        applicable = events_for_rule(rule, events)
        applicable_ids = {e.event_id for e in applicable}
        expected_ids = set(manifest.expected_matches.get(rule.id, []))
        error: str | None = None
        matched_ids: set[str] = set()

        try:
            ast = parse_condition(rule.condition)
            ref_errors = validate_condition_ast(ast, list(rule.selectors), rule.condition)
            if ref_errors:
                raise ValueError("; ".join(ref_errors))
            matched_ids = {
                event.event_id
                for event in applicable
                if evaluate_ast(
                    ast, rule.selectors, event.data, case_sensitive=case_sensitive
                )
            }
        except Exception as exc:  # noqa: BLE001 - recorded as structured rule execution error
            error = str(exc)
            matched_ids = set()

        true_positives = matched_ids & expected_ids
        false_positives = matched_ids - expected_ids
        false_negatives = expected_ids - matched_ids
        true_negatives = applicable_ids - matched_ids - expected_ids
        metrics = RuleMetrics(
            tp=len(true_positives),
            fp=len(false_positives),
            fn=len(false_negatives),
            tn=len(true_negatives),
        )
        tactics = catalog.tactic_ids_for_rule(rule) if catalog else rule.tactic_ids
        evaluations.append(
            RuleEvaluation(
                rule_id=rule.id,
                title=rule.title,
                category=rule.category,
                level=rule.level,
                tactics=tactics,
                techniques=rule.technique_ids,
                metrics=metrics,
                matched_event_ids=sorted(matched_ids),
                unexpected_matches=sorted(false_positives),
                missed_expected_ids=sorted(false_negatives),
                false_positive_events=[
                    event_by_id[eid].to_dict()
                    for eid in sorted(false_positives)
                    if eid in event_by_id
                ],
                error=error,
            )
        )

    totals = RuleMetrics(
        tp=sum(e.metrics.tp for e in evaluations),
        fp=sum(e.metrics.fp for e in evaluations),
        fn=sum(e.metrics.fn for e in evaluations),
        tn=sum(e.metrics.tn for e in evaluations),
    )
    return EvaluationReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        dataset_files=dataset_files or [],
        rules=evaluations,
        totals=totals,
        total_events=len(events),
        benign_events=sum(1 for e in events if e.label == "benign"),
        malicious_events=sum(1 for e in events if e.label == "malicious"),
    )


def dataset_integrity_checks(
    rules: list[DetectionRule],
    events: list[Event],
    manifest: ExpectationManifest,
) -> dict[str, Any]:
    """Report expectations that point to benign events or events with mismatched logsource."""
    rule_map = {r.id: r for r in rules}
    event_map = {e.event_id: e for e in events}
    benign_expectations: list[str] = []
    logsource_mismatches: list[str] = []
    for rule_id, expected_ids in manifest.expected_matches.items():
        rule = rule_map.get(rule_id)
        for eid in expected_ids:
            event = event_map.get(eid)
            if event is None:
                continue
            if event.label == "benign":
                benign_expectations.append(f"{rule_id}:{eid}")
            if rule is not None and not events_for_rule(rule, [event]):
                logsource_mismatches.append(f"{rule_id}:{eid}")
    return {
        "benign_expectations": benign_expectations,
        "logsource_mismatches": logsource_mismatches,
    }
