"""Sigma-style rule schema, metadata, condition, field and ATT&CK validation."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .attack import AttackCatalog
from .datasets import field_vocabulary, logsource_matches
from .errors import RuleValidationError
from .models import (
    ALLOWED_LEVELS,
    ALLOWED_STATUSES,
    REQUIRED_DETECTION_KEY,
    REQUIRED_RULE_FIELDS,
    DetectionRule,
    Event,
    ValidationIssue,
    ValidationResult,
)
from .sigma_engine import (
    extract_selector_fields,
    parse_condition,
    selector_modifier_errors,
    validate_condition_ast,
)

RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
ATTACK_TAG_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$", re.IGNORECASE)


@dataclass
class LibraryValidation:
    results: list[ValidationResult] = field(default_factory=list)
    total_errors: int = 0
    total_warnings: int = 0

    @property
    def valid(self) -> bool:
        return self.total_errors == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "rule_count": len(self.results),
            "valid_rule_count": sum(1 for r in self.results if r.valid),
            "total_errors": self.total_errors,
            "total_warnings": self.total_warnings,
            "results": [r.to_dict() for r in self.results],
        }


def _issue(result: ValidationResult, severity: str, code: str, field_name: str, message: str) -> None:
    result.issues.append(ValidationIssue(severity, code, field_name, message))


def validate_rule(
    rule: DetectionRule,
    *,
    events: list[Event] | None = None,
    catalog: AttackCatalog | None = None,
    duplicate_ids: set[str] | None = None,
) -> ValidationResult:
    result = ValidationResult(rule_id=rule.id or "<missing-id>", source_path=rule.source_path)
    raw = rule.raw

    for key in REQUIRED_RULE_FIELDS:
        if key not in raw or raw[key] is None:
            _issue(result, "error", "MISSING_METADATA", key, f"Required field '{key}' is missing")
    for key in ("title", "id", "status", "level", "description", "author"):
        if key in raw and raw[key] is not None and not str(raw[key]).strip():
            _issue(result, "error", "EMPTY_METADATA", key, f"Field '{key}' must not be empty")
    for key in ("references", "tags", "falsepositives", "fields"):
        if key in raw and raw[key] is not None and not isinstance(raw[key], list):
            _issue(
                result,
                "error",
                "INVALID_METADATA_TYPE",
                key,
                f"Field '{key}' must be a list, got {type(raw[key]).__name__}",
            )

    if rule.id and not RULE_ID_RE.match(rule.id):
        _issue(
            result,
            "error",
            "INVALID_RULE_ID",
            "id",
            f"Rule ID '{rule.id}' must be 3-64 characters of letters, digits, '.', '_' or '-'",
        )
    if duplicate_ids and rule.id in duplicate_ids:
        _issue(result, "error", "DUPLICATE_RULE_ID", "id", f"Duplicate rule ID '{rule.id}' in library")
    if rule.status and rule.status not in ALLOWED_STATUSES:
        _issue(
            result,
            "error",
            "INVALID_STATUS",
            "status",
            f"Invalid status '{rule.status}' (allowed: {', '.join(sorted(ALLOWED_STATUSES))})",
        )
    if rule.level and rule.level not in ALLOWED_LEVELS:
        _issue(
            result,
            "error",
            "INVALID_LEVEL",
            "level",
            f"Invalid level '{rule.level}' (allowed: {', '.join(sorted(ALLOWED_LEVELS))})",
        )

    if not isinstance(raw.get("logsource"), dict):
        if "logsource" in raw:
            _issue(result, "error", "INVALID_LOGSOURCE", "logsource", "'logsource' must be a mapping")
    elif not str(raw["logsource"].get("category", "")).strip():
        _issue(
            result,
            "error",
            "MISSING_LOGSOURCE",
            "logsource.category",
            "'logsource.category' is required to bind the rule to telemetry",
        )

    if not isinstance(raw.get("detection"), dict):
        if "detection" in raw:
            _issue(result, "error", "INVALID_DETECTION", "detection", "'detection' must be a mapping")
    else:
        detection = raw["detection"]
        condition = detection.get(REQUIRED_DETECTION_KEY)
        selectors = rule.selectors
        if not isinstance(condition, str) or not condition.strip():
            _issue(
                result,
                "error",
                "MISSING_CONDITION",
                "detection.condition",
                "detection.condition must be a non-empty string",
            )
        if not selectors:
            _issue(
                result,
                "error",
                "NO_SELECTORS",
                "detection",
                "At least one named selector besides 'condition' is required",
            )
        for name, selector in selectors.items():
            if not isinstance(selector, (dict, list, str)):
                _issue(
                    result,
                    "error",
                    "INVALID_SELECTOR",
                    f"detection.{name}",
                    f"Selector '{name}' must be a mapping or keyword list",
                )
            for err in selector_modifier_errors(selector):
                _issue(
                    result,
                    "error",
                    "INVALID_MODIFIER",
                    f"detection.{name}",
                    err,
                )
        if isinstance(condition, str) and condition.strip():
            try:
                ast = parse_condition(condition)
            except RuleValidationError as exc:  # includes ConditionSyntaxError
                _issue(
                    result,
                    "error",
                    "INVALID_CONDITION",
                    "detection.condition",
                    str(exc),
                )
            else:
                for err in validate_condition_ast(ast, list(selectors), condition):
                    code = (
                        "BROKEN_FIELD_REFERENCE"
                        if "unknown detection identifier" in err
                        or "selects no detection identifiers" in err
                        else "INVALID_CONDITION"
                    )
                    _issue(result, "error", code, "detection.condition", err)

    attack_tags = [str(tag) for tag in rule.tags if isinstance(tag, str)]
    if not rule.technique_ids:
        _issue(
            result,
            "error",
            "MISSING_ATTACK_TAG",
            "tags",
            "Rule must include at least one ATT&CK technique tag (e.g. attack.t1059.001)",
        )
    for tag in attack_tags:
        if tag.lower().startswith("attack.") and not ATTACK_TAG_RE.match(tag) and not re.match(
            r"^attack\.ta\d{4}$", tag, re.IGNORECASE
        ):
            _issue(
                result,
                "warning",
                "MALFORMED_ATTACK_TAG",
                "tags",
                f"ATT&CK tag '{tag}' does not match attack.tXXXX / attack.taXXXX format",
            )
    if catalog is not None:
        for tech_id in rule.technique_ids:
            if tech_id not in catalog.techniques:
                _issue(
                    result,
                    "warning",
                    "UNKNOWN_ATTACK_TECHNIQUE",
                    "tags",
                    f"Technique '{tech_id}' is not present in the bundled ATT&CK catalog",
                )

    if events is not None:
        matching = [e for e in events if logsource_matches(rule, e)]
        global_vocab = field_vocabulary(events)
        if matching:
            local_vocab = field_vocabulary(matching)
            for selector_name, selector in rule.selectors.items():
                for field_name in extract_selector_fields(selector):
                    if field_name not in local_vocab:
                        hint = (
                            " (field exists in other log sources only)"
                            if field_name in global_vocab
                            else ""
                        )
                        _issue(
                            result,
                            "error",
                            "BROKEN_FIELD_REFERENCE",
                            f"detection.{selector_name}.{field_name}",
                            f"Field '{field_name}' does not appear in events for "
                            f"logsource {rule.logsource}{hint}",
                        )
            for declared in rule.fields:
                if isinstance(declared, str) and declared.split("|", 1)[0] not in local_vocab:
                    _issue(
                        result,
                        "warning",
                        "UNKNOWN_DECLARED_FIELD",
                        "fields",
                        f"Declared field '{declared}' does not appear in matching events",
                    )
        else:
            _issue(
                result,
                "warning",
                "UNCOVERED_LOGSOURCE",
                "logsource",
                f"No synthetic events match logsource {rule.logsource}",
            )
            for selector_name, selector in rule.selectors.items():
                for field_name in extract_selector_fields(selector):
                    if field_name not in global_vocab:
                        _issue(
                            result,
                            "error",
                            "BROKEN_FIELD_REFERENCE",
                            f"detection.{selector_name}.{field_name}",
                            f"Field '{field_name}' does not appear in any synthetic dataset",
                        )
    return result


def validate_library(
    rules: list[DetectionRule],
    *,
    events: list[Event] | None = None,
    catalog: AttackCatalog | None = None,
) -> LibraryValidation:
    counts = Counter(r.id for r in rules)
    duplicates = {rid for rid, n in counts.items() if n > 1}
    results = [
        validate_rule(rule, events=events, catalog=catalog, duplicate_ids=duplicates)
        for rule in rules
    ]
    return LibraryValidation(
        results=results,
        total_errors=sum(len(r.errors()) for r in results),
        total_warnings=sum(1 for r in results for i in r.issues if i.severity == "warning"),
    )
