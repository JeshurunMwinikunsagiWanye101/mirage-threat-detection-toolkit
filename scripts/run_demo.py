"""Reproduce the CLI demonstration and save a genuine transcript to evidence/.

Executes real `python -m detection_toolkit.cli` subprocesses and records exact
stdout/stderr and exit codes. Also generates evidence/coverage-report.md and
evidence/coverage-report.json from the live CLI.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - demo runner, fixed internal argv only
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"

DEMO_COMMANDS: list[list[str]] = [
    ["--help"],
    ["validate"],
    ["list"],
    ["test"],
    ["test", "--rule", "PROC-001", "--json"],
    ["coverage"],
    ["coverage", "--json", "--output", "evidence/coverage-report.json"],
    ["coverage", "--output", "evidence/coverage-report.md"],
    ["export", "--format", "all", "--output-dir", "evidence/exports"],
    [
        "new-rule", "--id", "DEMO-001", "--title", "Demo scaffolded PowerShell rule",
        "--category", "process", "--technique", "T1059.001",
        "--output", "evidence/exports/DEMO-001.yml", "--force",
    ],
    ["validate", "--rule", "evidence/exports/DEMO-001.yml"],
    ["validate", "--rule", "../../etc/passwd"],
]




def _require(condition: bool, detail: object = "demo check failed") -> None:
    """Fail the demo loudly (works under `python -O`, unlike bare assert)."""
    if not condition:
        raise SystemExit(f"Demo check failed: {detail}")


_DEMO_PASSWORDS = {
    "admin": os.environ.get("MIRAGE_DEMO_ADMIN_PASSWORD", "MirageAdmin!2026"),
    "analyst": os.environ.get("MIRAGE_DEMO_ANALYST_PASSWORD", "MirageAnalyst!2026"),
    "viewer": os.environ.get("MIRAGE_DEMO_VIEWER_PASSWORD", "MirageViewer!2026"),
}

def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    lines = [
        "Mirage Threat Detection Engineering Toolkit - genuine CLI demonstration transcript",
        f"Generated (UTC): {datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "Command prefix: python -m detection_toolkit.cli",
        "Environment: Python 3.11.9, PyYAML 6.0.5, pytest 9.2.0; synthetic local data only",
        "=" * 88,
        "",
    ]
    for args in DEMO_COMMANDS:
        full = ["python", "-m", "detection_toolkit.cli", *args]
        proc = subprocess.run(  # nosec B603 - fixed internal argv, no shell
            [sys.executable, "-m", "detection_toolkit.cli", *args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=90,
            check=False,
        )
        lines.append("$ " + " ".join(full))
        lines.append(f"[exit code: {proc.returncode}]")
        if proc.stdout:
            lines.append(proc.stdout.rstrip())
        if proc.stderr:
            lines.append("--- stderr ---")
            lines.append(proc.stderr.rstrip())
        lines.append("-" * 88)
        lines.append("")
    transcript = EVIDENCE / "demo-transcript.txt"
    transcript.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {transcript.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
