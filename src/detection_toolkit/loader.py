"""Safe, bounded file loading utilities for rules, datasets and reference catalogs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .config import Settings
from .errors import DatasetError, LoaderError
from .models import DetectionRule


def resolve_within_root(path: str | Path, root: Path, *, label: str = "path") -> Path:
    """Resolve *path* and ensure it stays inside *root* (defends against traversal)."""
    base = Path(root).resolve()
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise LoaderError(
            f"Refusing {label} outside project root: {path}", code="PATH_ESCAPE"
        ) from exc
    return resolved


def read_text_bounded(path: Path, max_bytes: int, *, label: str = "file") -> str:
    if not path.is_file():
        raise LoaderError(f"{label.capitalize()} not found: {path}", code="FILE_NOT_FOUND")
    size = path.stat().st_size
    if size > max_bytes:
        raise LoaderError(
            f"{label.capitalize()} exceeds size limit ({size} > {max_bytes} bytes): {path}",
            code="FILE_TOO_LARGE",
        )
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LoaderError(f"Cannot read {label} {path}: {exc}", code="READ_ERROR") from exc


def load_yaml_mapping(path: Path, max_bytes: int) -> tuple[dict[str, Any], str]:
    text = read_text_bounded(path, max_bytes, label="rule file")
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise LoaderError(f"Invalid YAML in {path}: {exc}", code="YAML_PARSE_ERROR") from exc
    if not isinstance(parsed, dict):
        raise LoaderError(
            f"Rule file must contain a YAML mapping: {path}", code="YAML_SHAPE_ERROR"
        )
    return parsed, text


def load_json(path: Path, max_bytes: int, *, label: str = "JSON file") -> Any:
    text = read_text_bounded(path, max_bytes, label=label)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoaderError(
            f"Invalid JSON in {path} (line {exc.lineno}, column {exc.colno}): {exc.msg}",
            code="JSON_PARSE_ERROR",
        ) from exc


def discover_rule_files(settings: Settings, *, subdirectory: str | None = None) -> list[Path]:
    base = resolve_within_root(settings.rules_dir, settings.root, label="rules directory")
    if not base.is_dir():
        raise LoaderError(f"Rules directory not found: {base}", code="RULES_DIR_MISSING")
    search_root = resolve_within_root(
        base / subdirectory, settings.root, label="rules subdirectory"
    ) if subdirectory else base
    if not search_root.is_dir():
        raise LoaderError(f"Rules subdirectory not found: {search_root}", code="CATEGORY_NOT_FOUND")
    files = sorted(
        p for p in search_root.rglob("*")
        if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    return files


def load_rules_from_files(
    files: list[Path], settings: Settings
) -> tuple[list[DetectionRule], list[LoaderError]]:
    """Load YAML rule files, collecting per-file parse errors instead of aborting the batch."""
    rules: list[DetectionRule] = []
    errors: list[LoaderError] = []
    for path in files:
        try:
            data, _ = load_yaml_mapping(path, settings.max_file_bytes)
        except LoaderError as exc:
            errors.append(exc)
            continue
        category = path.parent.name if path.parent != settings.rules_dir else "uncategorized"
        rel = path.relative_to(settings.root).as_posix()
        rules.append(DetectionRule.from_yaml_mapping(data, category=category, source_path=rel))
    return rules, errors


def discover_dataset_files(settings: Settings) -> list[Path]:
    base = resolve_within_root(
        settings.datasets_dir, settings.root, label="datasets directory"
    )
    if not base.is_dir():
        raise DatasetError(f"Datasets directory not found: {base}", code="DATASETS_DIR_MISSING")
    return sorted(p for p in base.glob("*.jsonl") if p.is_file())


def load_jsonl(path: Path, max_bytes: int) -> list[tuple[int, dict[str, Any]]]:
    """Return (line_number, object) pairs with clear per-line errors."""
    text = read_text_bounded(path, max_bytes, label="dataset file")
    records: list[tuple[int, dict[str, Any]]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DatasetError(
                f"Invalid JSONL in {path.name}:{lineno}: {exc.msg}", code="JSONL_PARSE_ERROR"
            ) from exc
        if not isinstance(obj, dict):
            raise DatasetError(
                f"JSONL line {lineno} in {path.name} is not an object", code="JSONL_SHAPE_ERROR"
            )
        records.append((lineno, obj))
    return records
