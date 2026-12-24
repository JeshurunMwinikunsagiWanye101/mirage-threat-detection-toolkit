"""Shared pytest fixtures for synthetic rules and telemetry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from detection_toolkit.attack import AttackCatalog
from detection_toolkit.config import Settings
from detection_toolkit.datasets import load_events, load_expectations
from detection_toolkit.loader import discover_rule_files, load_rules_from_files
from detection_toolkit.models import DetectionRule

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings.from_env(root=ROOT)


@pytest.fixture(scope="session")
def catalog(settings: Settings) -> AttackCatalog:
    return AttackCatalog.from_file(settings.attack_catalog, settings.max_file_bytes)


@pytest.fixture(scope="session")
def rules(settings: Settings) -> list[DetectionRule]:
    files = discover_rule_files(settings)
    loaded, errors = load_rules_from_files(files, settings)
    assert not errors, errors
    return loaded


@pytest.fixture(scope="session")
def events(settings: Settings):
    loaded, _ = load_events(settings)
    return loaded


@pytest.fixture(scope="session")
def manifest(settings: Settings, events):
    return load_expectations(settings, known_event_ids={e.event_id for e in events})


def make_rule(rule_id: str = "TEST-001", **overrides: Any) -> DetectionRule:
    """Create a minimal valid rule and apply overrides for negative tests."""
    base: dict[str, Any] = {
        "title": "Synthetic test rule",
        "id": rule_id,
        "status": "test",
        "level": "medium",
        "description": "Synthetic rule for unit testing.",
        "author": "Mirage",
        "references": ["https://attack.mitre.org/"],
        "tags": ["attack.t1059.001"],
        "logsource": {"category": "process_creation", "product": "windows", "service": "sysmon"},
        "detection": {
            "selection": {"Image|endswith": "\\powershell.exe"},
            "condition": "selection",
        },
        "falsepositives": ["None expected"],
        "fields": ["Image"],
    }
    for key, value in overrides.items():
        if value is None:
            base.pop(key, None)
        else:
            base[key] = value
    return DetectionRule.from_yaml_mapping(
        base, category="process", source_path="tests/generated.yml"
    )
