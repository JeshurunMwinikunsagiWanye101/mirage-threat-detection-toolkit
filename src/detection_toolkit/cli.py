"""Command-line interface for the Mirage Threat Detection Engineering Toolkit."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

import yaml

from .attack import AttackCatalog
from .config import Settings, configure_logging
from .datasets import dataset_summary, load_events, load_expectations
from .errors import ConfigError, ReportError, ToolkitError
from .evaluator import dataset_integrity_checks, evaluate_rules
from .loader import (
    discover_rule_files,
    load_rules_from_files,
    resolve_within_root,
)
from .models import DetectionRule
from .reporter import (
    render_combined_html,
    render_combined_json,
    render_combined_markdown,
    render_coverage_html,
    render_coverage_json,
    render_coverage_markdown,
    render_evaluation_html,
    render_evaluation_json,
    render_evaluation_markdown,
    render_rule_documentation,
    write_output,
)
from .validator import validate_library

LOG = logging.getLogger("detection_toolkit.cli")
EXIT_OK = 0
EXIT_CHECK_FAILED = 1
EXIT_INPUT_ERROR = 2


class _CliError(ToolkitError):
    code = "CLI_ERROR"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="detection_toolkit.cli",
        description="Mirage Threat Detection Engineering Toolkit - validate, test and map Sigma-style rules offline.",
        epilog="All telemetry is synthetic; no network access or real attacks are performed.",
    )
    parser.add_argument("--root", help="Project root directory (default: repository root / MIRAGE_ROOT)")
    parser.add_argument("--verbose", action="store_true", help="Enable INFO logging to stderr")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="Log level")

    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="Validate rule metadata, conditions, fields and ATT&CK tags")
    p_validate.add_argument("--category", help="Only validate rules in this category directory")
    p_validate.add_argument("--rule", help="Validate a single rule file (relative to project root)")
    p_validate.add_argument("--json", action="store_true", help="Emit JSON output")
    p_validate.add_argument("--output", help="Write output to a file inside the project root")

    p_list = sub.add_parser("list", help="List detection rules")
    p_list.add_argument("--category", help="Filter by category")
    p_list.add_argument("--technique", help="Filter by ATT&CK technique ID, e.g. T1059.001")
    p_list.add_argument("--format", choices=["table", "json"], default="table")
    p_list.add_argument("--output", help="Write output to a file inside the project root")

    p_test = sub.add_parser("test", help="Execute rules against synthetic datasets and score TP/FP/FN/TN")
    p_test.add_argument("--category", help="Only evaluate rules in this category")
    p_test.add_argument("--rule", help="Only evaluate the rule with this ID")
    p_test.add_argument("--json", action="store_true", help="Emit JSON output")
    p_test.add_argument("--output", help="Write output to a file inside the project root")

    p_cov = sub.add_parser("coverage", help="Show MITRE ATT&CK coverage matrices and detection gaps")
    p_cov.add_argument("--json", action="store_true", help="Emit JSON output")
    p_cov.add_argument("--output", help="Write output to a file inside the project root")

    p_report = sub.add_parser("report", help="Generate combined evaluation + coverage report")
    p_report.add_argument("--format", choices=["markdown", "json", "html", "all"], default="markdown")
    p_report.add_argument("--output-dir", default="evidence", help="Directory inside project root")
    p_report.add_argument("--rule-docs", action="store_true", help="Also generate docs/rules/<id>.md")

    p_new = sub.add_parser("new-rule", help="Scaffold a new Sigma-style YAML rule")
    p_new.add_argument("--id", required=True, help="Unique rule ID, e.g. AUTH-004")
    p_new.add_argument("--title", required=True, help="Rule title")
    p_new.add_argument("--category", required=True, help="Category directory (authentication|process|persistence|network|exfiltration)")
    p_new.add_argument("--level", default="medium", help="Severity level")
    p_new.add_argument("--technique", default="T1078", help="ATT&CK technique ID (e.g. T1059.001)")
    p_new.add_argument("--output", help="Explicit output path inside project root")
    p_new.add_argument("--force", action="store_true", help="Overwrite existing file")

    p_export = sub.add_parser("export", help="Export evaluation, coverage or combined reports")
    p_export.add_argument("--format", choices=["markdown", "json", "html", "all", "docs"], default="markdown")
    p_export.add_argument(
        "--kind", choices=["evaluation", "coverage", "combined"], default="combined"
    )
    p_export.add_argument("--output", help="Explicit output file inside project root")
    p_export.add_argument("--output-dir", default="evidence/exports", help="Directory for 'all'/'docs' exports")

    return parser


def _settings_from_args(args: argparse.Namespace) -> Settings:
    root = Path(args.root).resolve() if getattr(args, "root", None) else None
    if root is not None and not root.is_dir():
        raise ConfigError(f"Project root does not exist: {root}")
    settings = Settings.from_env(root=root)
    if args.log_level:
        level = args.log_level
    else:
        level = "INFO" if args.verbose else settings.log_level
    configure_logging(Settings(
        root=settings.root,
        rules_dir=settings.rules_dir,
        datasets_dir=settings.datasets_dir,
        expectations_file=settings.expectations_file,
        attack_catalog=settings.attack_catalog,
        evidence_dir=settings.evidence_dir,
        output_dir=settings.output_dir,
        max_file_bytes=settings.max_file_bytes,
        case_sensitive=settings.case_sensitive,
        log_level=level,
        log_file=settings.log_file,
    ))
    return settings


def _load_catalog(settings: Settings) -> AttackCatalog:
    catalog_path = resolve_within_root(settings.attack_catalog, settings.root, label="ATT&CK catalog")
    return AttackCatalog.from_file(catalog_path, settings.max_file_bytes)


def _load_rules(settings: Settings, *, category: str | None = None, rule_file: str | None = None) -> tuple[list[DetectionRule], list[str]]:
    files = [resolve_within_root(rule_file, settings.root, label="rule file")] if rule_file else discover_rule_files(settings, subdirectory=category)
    return load_rules_from_files(files, settings)


def _emit(content: str, output: str | None, settings: Settings) -> None:
    if output:
        target = write_output(content, output, settings)
        print(f"Wrote {target.relative_to(settings.root).as_posix()}")
    else:
        sys.stdout.write(content if content.endswith("\n") else content + "\n")


def cmd_validate(args: argparse.Namespace, settings: Settings) -> int:
    rules, load_errors = _load_rules(settings, category=args.category, rule_file=args.rule)
    events, _ = load_events(settings)
    catalog = _load_catalog(settings)
    validation = validate_library(rules, events=events, catalog=catalog)
    error_messages = [f"[LOADER_ERROR] {err}" for err in load_errors]
    for result in validation.results:
        for issue in result.issues:
            if issue.severity == "error":
                error_messages.append(
                    f"{result.source_path} ({result.rule_id}) [{issue.code}] {issue.field}: {issue.message}"
                )
    if args.json:
        payload = validation.to_dict()
        payload["loader_errors"] = [str(e) for e in load_errors]
        _emit(json.dumps(payload, indent=2) + "\n", args.output, settings)
    else:
        lines = [
            (
                f"Validation summary: {validation.total_errors} error(s), "
                f"{validation.total_warnings} warning(s) across "
                f"{len(validation.results)} rule(s), {len(load_errors)} load error(s)."
            )
        ]
        for msg in error_messages:
            lines.append(f"  ERROR: {msg}")
        for result in validation.results:
            for issue in result.issues:
                if issue.severity == "warning":
                    lines.append(
                        f"  WARN: {result.source_path} ({result.rule_id}) "
                        f"[{issue.code}] {issue.field}: {issue.message}"
                    )
        if not error_messages:
            lines.append("All checked rules are valid.")
        _emit("\n".join(lines) + "\n", args.output, settings)
    return EXIT_CHECK_FAILED if error_messages else EXIT_OK


def cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    rules, load_errors = _load_rules(settings, category=args.category)
    catalog = _load_catalog(settings)
    if args.technique:
        wanted = args.technique.upper()
        rules = [r for r in rules if wanted in r.technique_ids or wanted in catalog.tactic_ids_for_rule(r)]
    if args.format == "json":
        payload = {
            "count": len(rules),
            "load_errors": [str(e) for e in load_errors],
            "rules": [
                catalog.map_rule(r)
                | {
                    "id": r.id,
                    "title": r.title,
                    "category": r.category,
                    "level": r.level,
                    "status": r.status,
                    "source_path": r.source_path,
                }
                for r in rules
            ],
        }
        _emit(json.dumps(payload, indent=2) + "\n", args.output, settings)
    else:
        lines = [f"{'ID':<12} {'CATEGORY':<16} {'LEVEL':<13} {'TECHNIQUES':<24} TITLE"]
        lines.append("-" * 100)
        for r in sorted(rules, key=lambda x: (x.category, x.id)):
            lines.append(
                f"{r.id:<12} {r.category:<16} {r.level:<13} "
                f"{','.join(r.technique_ids):<24} {r.title}"
            )
        lines.append(f"\nTotal: {len(rules)} rule(s)")
        _emit("\n".join(lines) + "\n", args.output, settings)
    return EXIT_INPUT_ERROR if load_errors else EXIT_OK


def cmd_test(args: argparse.Namespace, settings: Settings) -> int:
    rules, load_errors = _load_rules(settings, category=args.category)
    if args.rule:
        rules = [r for r in rules if r.id == args.rule]
        if not rules:
            raise _CliError(f"No rule found with ID '{args.rule}'")
    events, dataset_files = load_events(settings)
    manifest = load_expectations(settings, known_event_ids={e.event_id for e in events})
    catalog = _load_catalog(settings)
    report = evaluate_rules(rules, events, manifest, catalog=catalog, dataset_files=dataset_files, case_sensitive=settings.case_sensitive)
    integrity = dataset_integrity_checks(rules, events, manifest)
    if integrity["benign_expectations"] or integrity["logsource_mismatches"]:
        LOG.warning("Expectation integrity warnings: %s", integrity)
    if args.json:
        payload = report.to_dict()
        payload["load_errors"] = [str(e) for e in load_errors]
        payload["dataset_summary"] = dataset_summary(events)
        _emit(json.dumps(payload, indent=2) + "\n", args.output, settings)
    else:
        lines = [render_evaluation_markdown(report)]
        if load_errors:
            lines.append("Loader errors:\n" + "\n".join(f"- {e}" for e in load_errors))
        _emit("\n".join(lines), args.output, settings)
    exec_errors = [r.error for r in report.rules if r.error]
    return EXIT_CHECK_FAILED if (exec_errors or load_errors) else EXIT_OK


def cmd_coverage(args: argparse.Namespace, settings: Settings) -> int:
    rules, load_errors = _load_rules(settings)
    catalog = _load_catalog(settings)
    coverage = catalog.coverage(rules)
    if args.json:
        payload = dict(coverage)
        payload["load_errors"] = [str(e) for e in load_errors]
        _emit(json.dumps(payload, indent=2) + "\n", args.output, settings)
    else:
        _emit(render_coverage_markdown(coverage), args.output, settings)
    return EXIT_INPUT_ERROR if load_errors else EXIT_OK


def _build_combined(settings: Settings, *, category: str | None = None, rule_id: str | None = None):
    rules, load_errors = _load_rules(settings, category=category)
    if rule_id:
        rules = [r for r in rules if r.id == rule_id]
    events, dataset_files = load_events(settings)
    manifest = load_expectations(settings, known_event_ids={e.event_id for e in events})
    catalog = _load_catalog(settings)
    report = evaluate_rules(rules, events, manifest, catalog=catalog, dataset_files=dataset_files, case_sensitive=settings.case_sensitive)
    coverage = catalog.coverage(rules)
    return rules, report, coverage, catalog, load_errors


def cmd_report(args: argparse.Namespace, settings: Settings) -> int:
    rules, report, coverage, catalog, load_errors = _build_combined(settings)
    out_dir = resolve_within_root(args.output_dir, settings.root, label="output directory")
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = args.format
    if fmt in {"markdown", "all"}:
        p = write_output(render_combined_markdown(report, coverage), out_dir / "detection-report.md", settings)
        print(f"Wrote {p.relative_to(settings.root).as_posix()}")
    if fmt in {"json", "all"}:
        p = write_output(render_combined_json(report, coverage), out_dir / "detection-report.json", settings)
        print(f"Wrote {p.relative_to(settings.root).as_posix()}")
    if fmt in {"html", "all"}:
        p = write_output(render_combined_html(report, coverage), out_dir / "detection-report.html", settings)
        print(f"Wrote {p.relative_to(settings.root).as_posix()}")
    if args.rule_docs:
        docs_dir = resolve_within_root("docs/rules", settings.root, label="rule docs directory")
        docs_dir.mkdir(parents=True, exist_ok=True)
        for rule_id, content in render_rule_documentation(rules, catalog).items():
            p = write_output(content, docs_dir / f"{rule_id}.md", settings)
            print(f"Wrote {p.relative_to(settings.root).as_posix()}")
    if load_errors:
        for err in load_errors:
            print(f"Loader error: {err}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    return EXIT_OK


def cmd_new_rule(args: argparse.Namespace, settings: Settings) -> int:
    from .models import ALLOWED_LEVELS
    from .validator import validate_rule

    rule_id = args.id.strip()
    if not rule_id or not all(c.isalnum() or c in "._-" for c in rule_id):
        raise _CliError("Rule ID must contain only letters, digits, '.', '_' or '-'")
    category = args.category.strip().lower()
    if "/" in category or "\\" in category or ".." in category or not category.isalnum():
        raise _CliError("Category must be a simple alphanumeric directory name")
    if args.level not in ALLOWED_LEVELS:
        raise _CliError(f"Invalid level '{args.level}' (allowed: {', '.join(sorted(ALLOWED_LEVELS))})")
    technique = args.technique.strip().upper()
    if not technique.startswith("T") or not technique[1:].replace(".", "").isdigit():
        raise _CliError("Technique must look like T1059 or T1059.001")
    target_rel = args.output or f"rules/{category}/{rule_id}.yml"
    target = resolve_within_root(target_rel, settings.root, label="new rule output")
    if target.exists() and not args.force:
        raise _CliError(f"Rule file already exists (use --force to overwrite): {target_rel}")

    template: dict[str, Any] = {
        "title": args.title.strip(),
        "id": rule_id,
        "status": "experimental",
        "level": args.level,
        "description": "TODO: describe the suspicious behaviour this rule detects using synthetic telemetry.",
        "author": "Mirage — Cybersecurity Analyst | SOC Operations | Detection Engineering",
        "references": ["https://attack.mitre.org/"],
        "tags": [f"attack.{technique.lower()}", "attack.tactic.todo"],
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {"Image|endswith": "\\powershell.exe"},
            "filter": {"CommandLine": "*approved-maintenance-script.ps1*"},
            "condition": "selection and not filter",
        },
        "falsepositives": ["TODO: document known benign administrative activity"],
        "fields": ["Image", "CommandLine", "User"],
    }
    # Validate the scaffold so generated rules are syntactically sound; remove placeholder tactic tag.
    template["tags"] = [f"attack.{technique.lower()}"]
    rule = DetectionRule.from_yaml_mapping(
        template, category=category, source_path=target.relative_to(settings.root).as_posix()
    )
    result = validate_rule(rule)
    if not result.valid:
        raise _CliError("Generated template failed validation: " + "; ".join(i.message for i in result.errors()))
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        target.write_text(
            "# Mirage Threat Detection Toolkit — scaffolded rule (review before promotion)\n"
            + yaml.safe_dump(template, sort_keys=False, default_flow_style=False),
            encoding="utf-8",
        )
    except OSError as exc:
        raise ReportError(f"Cannot write rule file: {exc}") from exc
    print(f"Created {target.relative_to(settings.root).as_posix()} (status: experimental)")
    return EXIT_OK


def cmd_export(args: argparse.Namespace, settings: Settings) -> int:
    rules, report, coverage, catalog, load_errors = _build_combined(settings)
    out_dir = resolve_within_root(args.output_dir, settings.root, label="output directory")
    fmt, kind = args.format, args.kind

    if fmt == "docs":
        out_dir.mkdir(parents=True, exist_ok=True)
        for rule_id, content in render_rule_documentation(rules, catalog).items():
            p = write_output(content, out_dir / f"{rule_id}.md", settings)
            print(f"Wrote {p.relative_to(settings.root).as_posix()}")
        return EXIT_INPUT_ERROR if load_errors else EXIT_OK

    extensions = {"markdown": "md", "json": "json", "html": "html"}

    def content_for(target_fmt: str) -> str:
        if kind == "evaluation":
            return {
                "markdown": render_evaluation_markdown,
                "json": render_evaluation_json,
                "html": render_evaluation_html,
            }[target_fmt](report)
        if kind == "coverage":
            return {
                "markdown": render_coverage_markdown,
                "json": render_coverage_json,
                "html": render_coverage_html,
            }[target_fmt](coverage)
        return {
            "markdown": render_combined_markdown,
            "json": render_combined_json,
            "html": render_combined_html,
        }[target_fmt](report, coverage)

    formats = ["markdown", "json", "html"] if fmt == "all" else [fmt]
    for target_fmt in formats:
        content = content_for(target_fmt)
        if args.output and len(formats) == 1:
            target = write_output(content, args.output, settings)
        else:
            out_dir.mkdir(parents=True, exist_ok=True)
            filename = f"{kind}-report.{extensions[target_fmt]}"
            target = write_output(content, out_dir / filename, settings)
        print(f"Wrote {target.relative_to(settings.root).as_posix()}")
    return EXIT_INPUT_ERROR if load_errors else EXIT_OK


COMMANDS = {
    "validate": cmd_validate,
    "list": cmd_list,
    "test": cmd_test,
    "coverage": cmd_coverage,
    "report": cmd_report,
    "new-rule": cmd_new_rule,
    "export": cmd_export,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = _settings_from_args(args)
        return COMMANDS[args.command](args, settings)
    except ToolkitError as exc:
        print(exc.format_user_message(), file=sys.stderr)
        return EXIT_INPUT_ERROR if exc.code in {"CONFIG_ERROR", "LOADER_ERROR", "PATH_ESCAPE", "CLI_ERROR", "DATASET_ERROR", "REPORT_ERROR"} else EXIT_CHECK_FAILED
    except KeyboardInterrupt:
        print("[INTERRUPTED] Aborted by user.", file=sys.stderr)
        return EXIT_CHECK_FAILED
    except Exception:
        LOG.exception("Unexpected failure")
        print(
            "[INTERNAL_ERROR] Unexpected internal failure — details written to the log.",
            file=sys.stderr,
        )
        return EXIT_INPUT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
