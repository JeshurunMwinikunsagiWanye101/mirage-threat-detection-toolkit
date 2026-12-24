"""Core data structures for rules, events, validation, evaluation and coverage."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


ALLOWED_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
ALLOWED_STATUSES = frozenset({"experimental", "test", "stable", "deprecated", "unsupported"})
REQUIRED_RULE_FIELDS = (
    "title",
    "id",
    "status",
    "level",
    "description",
    "author",
    "references",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "fields",
)
REQUIRED_DETECTION_KEY = "condition"
ATTACK_TECHNIQUE_TAG_PREFIX = "attack.t"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


@dataclass
class DetectionRule:
    title: str
    id: str
    status: str
    level: str
    description: str
    author: str
    references: list[str]
    tags: list[str]
    logsource: dict[str, Any]
    detection: dict[str, Any]
    falsepositives: list[str]
    fields: list[str]
    category: str
    source_path: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def condition(self) -> str:
        value = self.detection.get(REQUIRED_DETECTION_KEY, "")
        return value if isinstance(value, str) else ""

    @property
    def selectors(self) -> dict[str, Any]:
        return {
            key: value
            for key, value in self.detection.items()
            if key != REQUIRED_DETECTION_KEY
        }

    @property
    def technique_ids(self) -> list[str]:
        ids: set[str] = set()
        for tag in self.tags:
            if not isinstance(tag, str):
                continue
            lowered = tag.lower()
            if lowered.startswith(ATTACK_TECHNIQUE_TAG_PREFIX):
                suffix = lowered[len(ATTACK_TECHNIQUE_TAG_PREFIX) :]
                if suffix and suffix[0].isdigit():
                    ids.add("T" + suffix.upper())
        return sorted(ids)

    @property
    def tactic_ids(self) -> list[str]:
        return sorted(
            {
                "TA" + tag[len("attack.ta") :].upper()
                for tag in self.tags
                if isinstance(tag, str)
                and tag.lower().startswith("attack.ta")
                and tag[len("attack.ta") :].isdigit()
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "id": self.id,
            "status": self.status,
            "level": self.level,
            "description": self.description,
            "author": self.author,
            "references": self.references,
            "tags": self.tags,
            "logsource": self.logsource,
            "detection": self.detection,
            "falsepositives": self.falsepositives,
            "fields": self.fields,
            "category": self.category,
            "source_path": self.source_path,
        }

    @classmethod
    def from_yaml_mapping(
        cls, data: dict[str, Any], *, category: str, source_path: str
    ) -> "DetectionRule":
        return cls(
            title=str(data.get("title", "") or ""),
            id=str(data.get("id", "") or ""),
            status=str(data.get("status", "") or ""),
            level=str(data.get("level", "") or ""),
            description=str(data.get("description", "") or ""),
            author=str(data.get("author", "") or ""),
            references=_as_list(data.get("references")),
            tags=_as_list(data.get("tags")),
            logsource=data.get("logsource") if isinstance(data.get("logsource"), dict) else {},
            detection=data.get("detection") if isinstance(data.get("detection"), dict) else {},
            falsepositives=_as_list(data.get("falsepositives")),
            fields=_as_list(data.get("fields")),
            category=category,
            source_path=source_path,
            raw=data,
        )


@dataclass(frozen=True)
class ValidationIssue:
    severity: str  # "error" | "warning"
    code: str
    field: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }


@dataclass
class ValidationResult:
    rule_id: str
    source_path: str
    issues: list[ValidationIssue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(issue.severity == "error" for issue in self.issues)

    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity == "error"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "source_path": self.source_path,
            "valid": self.valid,
            "issues": [i.to_dict() for i in self.issues],
        }


@dataclass(frozen=True)
class Event:
    event_id: str
    dataset: str
    label: str  # "benign" | "malicious"
    timestamp: str
    logsource: dict[str, Any]
    data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "dataset": self.dataset,
            "label": self.label,
            "timestamp": self.timestamp,
            "logsource": self.logsource,
            "data": self.data,
        }


@dataclass
class ExpectationManifest:
    version: int
    description: str
    expected_matches: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "description": self.description,
            "expected_matches": self.expected_matches,
        }


@dataclass
class RuleMetrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def evaluated(self) -> int:
        return self.tp + self.fp + self.fn + self.tn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0 if self.evaluated else 0.0

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.evaluated if self.evaluated else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "evaluated": self.evaluated,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "accuracy": round(self.accuracy, 4),
            "f1": round(self.f1, 4),
        }


@dataclass
class RuleEvaluation:
    rule_id: str
    title: str
    category: str
    level: str
    tactics: list[str]
    techniques: list[str]
    metrics: RuleMetrics
    matched_event_ids: list[str]
    unexpected_matches: list[str]
    missed_expected_ids: list[str]
    false_positive_events: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "level": self.level,
            "tactics": self.tactics,
            "techniques": self.techniques,
            "metrics": self.metrics.to_dict(),
            "matched_event_ids": self.matched_event_ids,
            "unexpected_matches": self.unexpected_matches,
            "missed_expected_ids": self.missed_expected_ids,
            "false_positive_events": self.false_positive_events,
            "error": self.error,
        }


@dataclass
class EvaluationReport:
    generated_at: str
    dataset_files: list[str]
    rules: list[RuleEvaluation]
    totals: RuleMetrics
    total_events: int
    benign_events: int
    malicious_events: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "dataset_files": self.dataset_files,
            "total_events": self.total_events,
            "benign_events": self.benign_events,
            "malicious_events": self.malicious_events,
            "totals": self.totals.to_dict(),
            "rules": [r.to_dict() for r in self.rules],
        }
