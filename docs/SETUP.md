# Setup & Reproducible Demo — Mirage Threat Detection Engineering Toolkit

## Verified Environment

| Component | Verified value |
|---|---|
| OS | Windows (PowerShell) |
| Python | 3.11.9 |
| PyYAML | 6.0.5 |
| pytest | 9.2.0 |
| Docker daemon | Not running in the build environment; no container build or scan was executed |
| `gh`, `bandit`, `ruff`, `trivy` | Not preinstalled; no external security scanner was executed for this project |

No network access is required once dependencies are installed. All data is local and synthetic.

## Installation

```powershell
cd "C:\Users\ALIENWARE\Desktop\New folder\mirage-portfolio\mirage-threat-detection-toolkit"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Alternatively, if `PyYAML` and `pytest` are already available globally, no virtual environment is needed.

### Configuration

Copy `.env.example` to `.env` to override defaults (paths, file size cap, case sensitivity, logging). All variables have safe local defaults; no secrets are required.

```powershell
Copy-Item .env.example .env
```

Set `PYTHONPATH=src` when running from the repository root (or install the package with `pip install -e .` after adding a `pyproject.toml`; this project intentionally keeps installation dependency-free beyond `requirements.txt`).

```powershell
$env:PYTHONPATH = "src"
$env:PYTHONIOENCODING = "utf-8"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
```

## Quickstart & Reproducible Demonstration

Single-command reproduction of the transcript and generated coverage reports:

```powershell
python scripts/run_demo.py
```

Or run these commands in order to reproduce `evidence/demo-transcript.txt`, `evidence/coverage-report.md` and `evidence/coverage-report.json`:

```powershell
python -m detection_toolkit.cli --help
python -m detection_toolkit.cli validate
python -m detection_toolkit.cli list
python -m detection_toolkit.cli test
python -m detection_toolkit.cli coverage --json --output evidence/coverage-report.json
python -m detection_toolkit.cli coverage --output evidence/coverage-report.md
python -m detection_toolkit.cli export --format all --output-dir evidence/exports
python -m detection_toolkit.cli new-rule --id DEMO-001 --title "Demo scaffold" --category process --technique T1059.001 --output evidence/exports/DEMO-001.yml --force
```

Run the test suite and capture exact results:

```powershell
python -m pytest -q
```

Expected (verified on 2026-12-24): **63 passed** in ~3 seconds. Exact command, exit code and output are recorded in `evidence/test-results.txt`.

## Regenerating Synthetic Telemetry

```powershell
python scripts/generate_synthetic_datasets.py
```

This deterministically regenerates the three JSONL datasets (78 events total) and `datasets/expectations.json`. Rule evaluation metrics should remain unchanged unless rules or expectations are modified.
