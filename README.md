# Mirage Threat Detection Engineering Toolkit

[![CI](https://github.com/JeshurunMwinikunsagiWanye101/mirage-threat-detection-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/JeshurunMwinikunsagiWanye101/mirage-threat-detection-toolkit/actions/workflows/ci.yml)

> **Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security**
> Cyber Security student at the University of Mines and Technology (UMaT), Ghana; completed cybersecurity practical labs; **awaiting** NextPath Ghana certificate (not yet awarded).

**Status badge:** `Build complete · G1–G5 executed · Independent QA pending` — all automated tests and demos below were actually executed; no independent QA approval is claimed.

Project 02 of the Mirage Cybersecurity Portfolio.

---

## 1. Overview / Problem Statement / Why It Matters

Detection rules are code, but small SOC teams often lack an offline way to validate rule metadata and conditions, check ATT&CK coverage, and measure false positives before shipping a rule to production. A broken condition or untested wildcard can flood an analyst queue or silently miss malicious behaviour.

**Mirage Threat Detection Engineering Toolkit** treats Sigma-style rules as testable artefacts. It validates a YAML rule library, executes rules against labelled synthetic Windows/Sysmon, Linux auth and proxy/network JSONL telemetry, scores matches against an expectation manifest (TP/FP/FN/TN, precision, recall, accuracy, F1), maps rules to a bundled MITRE ATT&CK reference catalog, and exports coverage/gap and evaluation reports. Everything runs locally with fabricated data — no SIEM license, network connection or real attack is required.

## 2. Features

- **15 real Sigma-compatible YAML rules** across `authentication`, `process`, `persistence`, `network`, `exfiltration`, each with complete metadata, `logsource`, `detection` (selection/filter/condition), `falsepositives`, `fields` and `attack.tXXXX` tags.
- **Structured validation:** required metadata, valid `status`/`level`, condition AST grammar, unknown selector identifiers, broken field references checked against the dataset field vocabulary, missing ATT&CK tags, unsupported modifiers, duplicate rule IDs, bounded file reads, `yaml.safe_load` only.
- **Working Sigma-subset engine:** field equality, case-insensitive strings, `*` and `?` wildcards, list `IN`, `null`/absence, keyword lists, `and`, `or`, `not`, parentheses, `1/all/N of them`, `1/all/N of <prefix>*`, and `|contains`, `|startswith`, `|endswith`, `|gt`, `|gte`, `|lt`, `|lte` modifiers.
- **MITRE ATT&CK mapping:** bundled offline catalog (11 tactics, 21 techniques), tactic × category coverage matrices, covered vs uncovered techniques and explicit detection gaps.
- **Synthetic test corpus:** 78 labelled events (45 benign, 33 malicious) in three JSONL datasets plus `datasets/expectations.json`, regenerable via `scripts/generate_synthetic_datasets.py`.
- **Metrics computed from real evaluation:** TP/FP/FN/TN and precision/recall/accuracy/F1 per rule and in aggregate; controlled benign false-positive analysis.
- **CLI:** `validate`, `list`, `test`, `coverage`, `report`, `new-rule`, `export` (Markdown, JSON, HTML, rule documentation).
- **Security-conscious design:** path confinement, file size caps, no `eval`/`exec` on conditions, HTML escaping, timestamped logging, no secrets.

## 3. Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11 (type hints, dataclasses) |
| YAML parsing | PyYAML 6.0.5 (`safe_load`) |
| Testing | pytest 9.2.0 |
| Data format | Sigma-style YAML, JSONL synthetic telemetry, JSON catalog/manifest |
| Output | Markdown, JSON, static escaped HTML |
| Configuration | `os.environ` / optional `.env` (see `.env.example`) |

Verified dependencies: `requirements.txt` (`PyYAML>=6.0,<7.0`, `pytest>=7.0,<10.0`). No external DB, web server or container runtime is required.

## 4. Architecture

```mermaid
flowchart LR
    subgraph INPUT["Local Synthetic Inputs"]
        R["rules/**/*.yml"]
        D["datasets/*.jsonl"]
        M["datasets/expectations.json"]
        C["config/attack_catalog.json"]
    end
    subgraph CORE["src/detection_toolkit"]
        CLI["cli.py"]
        LD["loader.py + config.py + errors.py"]
        VAL["validator.py"]
        ENG["sigma_engine.py"]
        DS["datasets.py"]
        ATK["attack.py"]
        EV["evaluator.py"]
        RP["reporter.py"]
    end
    subgraph OUT["Evidence / Exports"]
        EV1["evidence/test-results.txt"]
        EV2["evidence/demo-transcript.txt"]
        EV3["evidence/coverage-report.md / .json"]
        EV4["evidence/exports/*.{md,json,html}"]
    end
    R --> LD --> VAL --> CLI
    D --> DS --> EV
    M --> DS
    C --> ATK
    VAL --> ENG
    ENG --> EV
    EV --> RP
    ATK --> RP
    CLI --> EV1
    CLI --> EV2
    RP --> EV3
    RP --> EV4
```

Full module responsibilities, condition grammar, data flow and trust boundaries: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Design requirements and acceptance criteria: [`docs/DESIGN.md`](docs/DESIGN.md).

## 5. Installation & Configuration

See [`docs/SETUP.md`](docs/SETUP.md) for the complete verified walkthrough.

```powershell
cd "C:\Users\ALIENWARE\Desktop\New folder\mirage-portfolio\mirage-threat-detection-toolkit"
pip install -r requirements.txt
Copy-Item .env.example .env   # optional defaults overrides
$env:PYTHONPATH = "src"
$env:PYTHONIOENCODING = "utf-8"
python -m detection_toolkit.cli --help
```

All variables in `.env.example` have safe local defaults, so `.env` is optional. No API keys or tokens are used.

## 6. Usage & Reproducible Demonstration

```powershell
python -m detection_toolkit.cli validate
python -m detection_toolkit.cli list
python -m detection_toolkit.cli test
python -m detection_toolkit.cli coverage
python -m detection_toolkit.cli report --format all --output-dir evidence/exports
python -m detection_toolkit.cli new-rule --id DEMO-001 --title "Demo scaffold" --category process --technique T1059.001 --output evidence/exports/DEMO-001.yml
python scripts/run_demo.py
```

`scripts/run_demo.py` executes the full CLI demo via subprocesses and writes the genuine transcript to `evidence/demo-transcript.txt`, plus generated `evidence/coverage-report.md` and `evidence/coverage-report.json`.

**Verified evaluation results (computed, not hardcoded):** 78 synthetic events (45 benign / 33 malicious), 15 rules → **24 TP, 4 FP, 8 FN, 156 TN; precision 85.7%, recall 75.0%, accuracy 93.8%, F1 80.0%**. ATT&CK coverage: **15/21 techniques (71.43%)**, **10/11 tactics**; gap: `TA0009 Collection`, and six uncovered techniques (`T1003`, `T1005`, `T1055`, `T1070.004`, `T1082`, `T1105`).

## 7. Testing

Exact command executed: `python -m pytest -q` (with `PYTHONPATH=src`).

```
...............................................................          [100%]
63 passed in 3.10s
```

Exit code `0`; **63 passed, 0 failed**. Full exact output and environment details: [`evidence/test-results.txt`](evidence/test-results.txt).

The suite covers YAML/schema validation, missing metadata, invalid level/status, invalid conditions, broken field references, duplicate IDs, `yaml.safe_load` security, path traversal rejection, condition evaluator semantics (wildcards, negation, `of them`, modifiers, IN), ATT&CK mapping and gaps, TP/FP/FN/TN and precision/recall math, manifest integrity, and all CLI subcommands plus HTML escaping via subprocess.

## 8. Security Considerations & Authorized Use

Synthetic/fabricated local data only — no real customer telemetry, credentials, malware, unauthorized scanning or exploitation. RFC 5737 documentation IPs and `.example.*` hostnames are used throughout.

Controls include project-root path confinement (`PATH_ESCAPE`), 2 MB input size cap, `yaml.safe_load` only, AST-based condition parsing with no `eval`/`exec`, `html.escape` for all report fields, bounded structured errors with no stack traces in CLI output, and no secrets in code or `.env.example`. See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model and [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution rules.

## 9. Skills Demonstrated

Detection engineering (Sigma rule authoring and validation) · SOC detection validation and false-positive tuning · MITRE ATT&CK coverage mapping and gap analysis · Python modular architecture and dataclass modelling · recursive-descent parser / expression evaluation · test-driven development with pytest · secure file IO and HTML escaping · reproducible CLI design · technical documentation and evidence capture.

## 10. Limitations & Future Improvements

Single-event evaluation only (no time-window correlation or thresholds), static offline ATT&CK catalog subset, curated synthetic expectations, and a bounded Sigma subset (no regex/CIDR/aggregation/`near`). Deliberate false negatives and false positives are documented with exact event IDs. Full detail: [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## 11. Screenshots / Demonstration Evidence Links

- [`evidence/test-results.txt`](evidence/test-results.txt) — exact `python -m pytest -q` output and exit code.
- [`evidence/demo-transcript.txt`](evidence/demo-transcript.txt) — genuine CLI transcript with commands, outputs and exit codes.
- [`evidence/coverage-report.md`](evidence/coverage-report.md) — generated ATT&CK coverage and gap report.
- [`evidence/coverage-report.json`](evidence/coverage-report.json) — machine-readable coverage report.
- [`evidence/exports/`](evidence/exports/) — generated Markdown/JSON/HTML combined reports and scaffolded demo rule (regenerate with `scripts/run_demo.py`; ignored by git as generated output).

## 12. License & Contribution Guidance

Licensed under the [MIT License](LICENSE). Contributions are welcome under [CONTRIBUTING.md](CONTRIBUTING.md): add synthetic data only, run `python -m pytest -q` and `cli validate`/`cli test` before proposing changes, and keep rule metadata complete.

---

*Built by Mirage for the Mirage Cybersecurity Portfolio (Project 02). Local build only; independent QA report is added separately after review.*
