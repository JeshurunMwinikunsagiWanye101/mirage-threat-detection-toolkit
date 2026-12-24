"""Synthetic labelled event datasets and expectation manifest loading/integrity checks."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .config import Settings
from .errors import DatasetError
from .loader import discover_dataset_files, load_json, load_jsonl, resolve_within_root
from .models import DetectionRule, Event, ExpectationManifest

VALID_LABELS = frozenset({"benign", "malicious"})
REQUIRED_EVENT_KEYS = ("event_id", "dataset", "label", "timestamp", "logsource", "data")


def parse_event(obj: dict[str, Any], *, source: str, lineno: int) -> Event:
    missing = [key for key in REQUIRED_EVENT_KEYS if key not in obj]
    if missing:
        raise DatasetError(
            f"{source}:{lineno} missing required keys: {', '.join(missing)}",
            code="EVENT_SCHEMA_ERROR",
        )
    label = str(obj["label"])
    if label not in VALID_LABELS:
        raise DatasetError(
            f"{source}:{lineno} invalid label {label!r} (expected benign or malicious)",
            code="EVENT_LABEL_ERROR",
        )
    if not isinstance(obj["logsource"], dict) or not isinstance(obj["data"], dict):
        raise DatasetError(
            f"{source}:{lineno} 'logsource' and 'data' must be objects",
            code="EVENT_SCHEMA_ERROR",
        )
    event_id = str(obj["event_id"]).strip()
    if not event_id:
        raise DatasetError(f"{source}:{lineno} empty event_id", code="EVENT_SCHEMA_ERROR")
    return Event(
        event_id=event_id,
        dataset=str(obj["dataset"]),
        label=label,
        timestamp=str(obj["timestamp"]),
        logsource=obj["logsource"],
        data=obj["data"],
    )


def load_events(
    settings: Settings, *, files: list[Path] | None = None
) -> tuple[list[Event], list[str]]:
    selected = files if files is not None else discover_dataset_files(settings)
    events: list[Event] = []
    seen: set[str] = set()
    names: list[str] = []
    for path in selected:
        safe = resolve_within_root(path, settings.root, label="dataset file")
        names.append(safe.relative_to(settings.root).as_posix())
        for lineno, obj in load_jsonl(safe, settings.max_file_bytes):
            event = parse_event(obj, source=safe.name, lineno=lineno)
            if event.event_id in seen:
                raise DatasetError(
                    f"Duplicate event_id {event.event_id!r} in {safe.name}:{lineno}",
                    code="DUPLICATE_EVENT_ID",
                )
            seen.add(event.event_id)
            events.append(event)
    return events, names


def load_expectations(
    settings: Settings,
    *,
    known_rule_ids: set[str] | None = None,
    known_event_ids: set[str] | None = None,
) -> ExpectationManifest:
    path = resolve_within_root(
        settings.expectations_file, settings.root, label="expectations file"
    )
    data = load_json(path, settings.max_file_bytes, label="expectations manifest")
    if not isinstance(data, dict) or not isinstance(data.get("expected_matches"), dict):
        raise DatasetError(
            "Expectations manifest must be an object with 'expected_matches' mapping",
            code="MANIFEST_SCHEMA_ERROR",
        )
    expected: dict[str, list[str]] = {}
    for rule_id, event_ids in data["expected_matches"].items():
        if not isinstance(event_ids, list) or not all(isinstance(e, str) for e in event_ids):
            raise DatasetError(
                f"Expectations for '{rule_id}' must be a list of event IDs",
                code="MANIFEST_SCHEMA_ERROR",
            )
        expected[str(rule_id)] = sorted(set(event_ids))
    if known_rule_ids is not None:
        unknown_rules = sorted(set(expected) - known_rule_ids)
        if unknown_rules:
            raise DatasetError(
                f"Expectations reference unknown rule IDs: {', '.join(unknown_rules)}",
                code="MANIFEST_UNKNOWN_RULE",
            )
    if known_event_ids is not None:
        unknown_events = sorted({eid for ids in expected.values() for eid in ids} - known_event_ids)
        if unknown_events:
            raise DatasetError(
                f"Expectations reference unknown event IDs: {', '.join(unknown_events[:10])}",
                code="MANIFEST_UNKNOWN_EVENT",
            )
    return ExpectationManifest(
        version=int(data.get("version", 1)),
        description=str(data.get("description", "")),
        expected_matches=expected,
    )


def logsource_matches(rule: DetectionRule, event: Event) -> bool:
    """A rule's logsource constrains event logsource fields; unspecified fields are wildcards."""
    rule_ls = rule.logsource
    event_ls = event.logsource
    for key in ("category", "product", "service"):
        expected = rule_ls.get(key)
        if expected is not None and str(expected) != str(event_ls.get(key, "")):
            return False
    return True


def events_for_rule(rule: DetectionRule, events: list[Event]) -> list[Event]:
    return [event for event in events if logsource_matches(rule, event)]


def field_vocabulary(events: list[Event]) -> set[str]:
    fields: set[str] = set()
    for event in events:
        fields.update(str(key).split("|", 1)[0] for key in event.data)
    return fields


def dataset_summary(events: list[Event]) -> dict[str, Any]:
    labels = Counter(e.label for e in events)
    datasets = Counter(e.dataset for e in events)
    categories = Counter(str(e.logsource.get("category", "")) for e in events)
    return {
        "total": len(events),
        "benign": labels["benign"],
        "malicious": labels["malicious"],
        "by_dataset": dict(sorted(datasets.items())),
        "by_category": dict(sorted(categories.items())),
    }


def load_expectations_from_file(path: str | Path, max_bytes: int) -> ExpectationManifest:
    data = load_json(Path(path), max_bytes, label="expectations manifest")
    if not isinstance(data, dict) or not isinstance(data.get("expected_matches"), dict):
        raise DatasetError("Invalid expectations manifest", code="MANIFEST_SCHEMA_ERROR")
    return ExpectationManifest(
        version=int(data.get("version", 1)),
        description=str(data.get("description", "")),
        expected_matches={
            str(k): sorted(set(v)) for k, v in data["expected_matches"].items()
        },
    )
