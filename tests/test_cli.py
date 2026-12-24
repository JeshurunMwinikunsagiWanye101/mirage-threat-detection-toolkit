"""End-to-end CLI tests executed via subprocess (real interpreter invocation)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / ".pytest-artifacts"


@pytest.fixture(autouse=True)
def clean_artifacts():
    if ARTIFACTS.exists():
        shutil.rmtree(ARTIFACTS)
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    yield
    shutil.rmtree(ARTIFACTS, ignore_errors=True)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "detection_toolkit.cli", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


def test_help_lists_all_subcommands():
    proc = run_cli("--help")
    assert proc.returncode == 0
    for command in ("validate", "list", "test", "coverage", "report", "new-rule", "export"):
        assert command in proc.stdout


def test_validate_succeeds():
    proc = run_cli("validate")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "0 error(s)" in proc.stdout
    assert "All checked rules are valid." in proc.stdout


def test_validate_reports_invalid_rule_file():
    bad = ARTIFACTS / "broken.yml"
    bad.write_text(
        "title: Broken\nid: BAD-001\nlevel: impossible\n"
        "tags: [attack.ta0002]\nlogsource: {category: process_creation}\n"
        "detection:\n  selection: {UnknownField: 1}\n  condition: selection and ghost\n",
        encoding="utf-8",
    )
    proc = run_cli("validate", "--rule", ".pytest-artifacts/broken.yml", "--json")
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["valid"] is False
    codes = {i["code"] for i in data["results"][0]["issues"]}
    assert {"MISSING_METADATA", "INVALID_LEVEL", "MISSING_ATTACK_TAG", "BROKEN_FIELD_REFERENCE"} <= codes


def test_list_json_and_category_filter():
    proc = run_cli("list", "--category", "process", "--format", "json")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["count"] == 3
    assert {r["id"] for r in data["rules"]} == {"PROC-001", "PROC-002", "PROC-003"}


def test_test_json_metrics():
    proc = run_cli("test", "--json")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["totals"]["tp"] == 24
    assert data["totals"]["fp"] == 4
    assert data["totals"]["fn"] == 8
    assert data["totals"]["tn"] == 156
    assert data["total_events"] == 78


def test_coverage_json_reports_gaps():
    proc = run_cli("coverage", "--json")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["mapped_percentage"] == 100.0
    assert "TA0009" in data["uncovered_tactics"]
    assert any(t["id"] == "T1005" for t in data["uncovered_techniques"])


def test_report_generates_markdown_json_html_and_rule_docs():
    proc = run_cli("report", "--format", "all", "--output-dir", ".pytest-artifacts/report", "--rule-docs")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = ARTIFACTS / "report"
    for name in ("detection-report.md", "detection-report.json", "detection-report.html"):
        assert (out / name).is_file() and (out / name).stat().st_size > 100
    assert (ROOT / "docs" / "rules" / "PROC-001.md").is_file()
    shutil.rmtree(ROOT / "docs" / "rules", ignore_errors=True)


def test_new_rule_scaffolding_and_validation():
    proc = run_cli(
        "new-rule", "--id", "TEST-999", "--title", "Synthetic scaffold test",
        "--category", "process", "--technique", "T1059.001",
        "--output", ".pytest-artifacts/TEST-999.yml",
    )
    assert proc.returncode == 0, proc.stderr
    scaffold = ARTIFACTS / "TEST-999.yml"
    assert scaffold.is_file()
    val = run_cli("validate", "--rule", ".pytest-artifacts/TEST-999.yml")
    assert val.returncode == 0, val.stdout + val.stderr


def test_export_all_formats_and_html_escaping():
    proc = run_cli("export", "--format", "all", "--output-dir", ".pytest-artifacts/exports")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = ARTIFACTS / "exports"
    assert (out / "combined-report.md").is_file()
    assert (out / "combined-report.json").is_file()
    html_doc = (out / "combined-report.html").read_text(encoding="utf-8")
    assert "<html" in html_doc and "<table>" in html_doc
    assert "&amp;" in html_doc  # MITRE ATT&CK escaped in HTML


def test_path_traversal_rejected_by_cli():
    proc = run_cli("validate", "--rule", "../../etc/passwd")
    assert proc.returncode == 2
    assert "PATH_ESCAPE" in proc.stderr


def test_unknown_rule_id_rejected_by_test_command():
    proc = run_cli("test", "--rule", "NO-SUCH-RULE")
    assert proc.returncode == 2
    assert "CLI_ERROR" in proc.stderr
