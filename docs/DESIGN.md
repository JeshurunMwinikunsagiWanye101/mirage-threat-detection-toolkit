# Design — Mirage Threat Detection Engineering Toolkit

**Project:** `mirage-threat-detection-toolkit` (Project 02, Mirage Cybersecurity Portfolio)
**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security
**Status:** Design & implementation baseline (v1.0)
**Date:** 2026-12-24

---

## 1. Problem Statement

SOC analysts and detection engineers routinely author Sigma-style detection rules, but small teams often lack a lightweight, offline, reproducible way to:

- validate that rules contain complete metadata and syntactically valid conditions,
- map rules to MITRE ATT&CK tactics and techniques and identify coverage gaps,
- execute those rules against known-good (benign) and known-malicious synthetic telemetry,
- measure true positives (TP), false positives (FP), false negatives (FN), true negatives (TN), precision, recall and accuracy before deploying a rule to production,
- produce auditable evidence of rule quality and detection coverage.

Commercial detection platforms require licenses, network access and production telemetry. This toolkit solves the problem locally using only synthetic data.

## 2. Why It Matters

An unvalidated rule with a broken condition, missing ATT&CK mapping or untested wildcards can flood a SIEM with false positives or silently miss real behaviour. Treating detection rules as testable code — with an expectation manifest, a real evaluation engine and computed metrics — improves signal quality and makes coverage gaps explicit rather than assumed.

## 3. Users & Use Cases

| User | Goal |
|---|---|
| SOC Tier 1/2 analyst | Validate a new rule, inspect its ATT&CK mapping, run it against synthetic telemetry |
| Detection engineer | Measure FP/FN before promotion; document gaps; scaffold new rules consistently |
| Portfolio reviewer / educator | Reproduce a full detection-engineering workflow offline with inspectable evidence |

## 4. Functional Requirements

1. **Rule library:** >= 12 real Sigma-compatible YAML rules organized under `rules/<category>/` for `authentication`, `process`, `persistence`, `network`, `exfiltration`. Each rule includes `title`, `id`, `status`, `level`, `description`, `author`, `references`, `tags` (with `attack.tXXXX`), `logsource`, `detection` (`selection`/`filter`/`condition`), `falsepositives`, `fields`.
2. **Validation:** YAML parse with clear error messages; required metadata check; valid status/level; condition grammar and identifier reference check; broken field-reference check against dataset field vocabulary; ATT&CK tag presence; duplicate rule ID detection across the library.
3. **ATT&CK mapping:** bundled offline catalog (`config/attack_catalog.json`) with tactic and technique names; coverage matrix by tactic and by rule category; explicit uncovered-technique and uncovered-tactic gaps.
4. **Synthetic datasets:** JSONL telemetry shaped like Windows/Sysmon, Linux auth and proxy/network events, each event labelled `benign` or `malicious` with a stable `event_id`; an expectation manifest (`datasets/expectations.json`) declaring `rule_id -> expected matching event IDs`.
5. **Execution engine:** genuine per-event evaluation of Sigma-style conditions: `selection`, `filter`, `and`, `or`, `not`, `1 of them`, `all of them`, `N of them`, identifier wildcards (e.g. `1 of selection*`), parentheses, field equality, list `IN`, case-insensitive string matching, `*` wildcard matching, and practical field modifiers (`|contains`, `|startswith`, `|endswith`, `|gt`, `|gte`, `|lt`, `|lte`).
6. **Test evaluation:** compare expected vs observed matches for each rule, compute TP/FP/FN/TN, precision, recall, accuracy and F1; controlled benign dataset FP analysis; coverage and gap reporting.
7. **CLI:** `validate`, `list`, `test`, `coverage`, `report`, `new-rule`, `export` (JSON/HTML/Markdown) plus rule documentation generation.
8. **Reports:** Markdown, JSON and HTML exports with all metrics computed from actual evaluation (no hardcoded results).

## 5. Non-Functional Requirements

- Python 3.11, stdlib + `PyYAML` (+ `pytest` for tests) only; no external services, no network calls at runtime.
- Modular package under `src/detection_toolkit/`; type hints and dataclasses for core structures.
- Environment-based configuration with safe local defaults (`.env.example`); no secrets.
- Logging to stderr with timestamps; no payload/secret logging.
- Safe path handling: resolved paths constrained inside configured root; bounded file sizes (default 2 MB per rule/dataset file); graceful structured errors with non-zero exit codes and no stack traces in user-facing output.
- Synthetic/local data only. No scanning, exploitation, real malware, live telemetry or unauthorized testing.

## 6. Dependencies

| Dependency | Version constraint | Purpose |
|---|---|---|
| Python | 3.11 | Runtime |
| PyYAML | >=6.0,<7.0 | Sigma YAML parsing |
| pytest | >=7.0 | Test suite (dev) |

No database server is required; JSONL files and JSON catalog/manifest are the only persistent inputs. Reports are written as files in `evidence/` or a user-specified output directory.

## 7. Data Model

```
DetectionRule
  title, id, status, level, description, author, references[], tags[],
  logsource {category, product, service}, detection {<identifier>: dict|list, condition: str},
  falsepositives[], fields[], category (directory name), source_path

ValidationIssue(severity, code, field, message)
ValidationResult(rule_id, source_path, issues[], valid)

Event
  event_id, dataset, label ("benign"|"malicious"), timestamp,
  logsource {category, product, service}, data {field: value}

ExpectationManifest(version, description, expected_matches: {rule_id: [event_id]})

RuleMetrics(tp, fp, fn, tn) with computed properties (evaluated, precision, recall, accuracy, f1)
RuleEvaluation(rule_id, title, category, level, tactics, techniques, metrics,
               matched_event_ids, unexpected_matches, missed_expected_ids)
EvaluationReport(rules[], totals, generated_at, dataset_files[])

CoverageReport(tactic_matrix, category_matrix, uncovered_techniques,
               uncovered_tactics, rule_count, mapped_rule_count, mapped_percentage)
```

## 8. Security Requirements

- All input paths are resolved and checked to remain within the configured project root (path traversal defence); `--output-dir` is confined likewise.
- File size caps prevent resource exhaustion from oversized YAML/JSONL.
- HTML report generation escapes all dynamic content (`html.escape`) to avoid HTML/script injection from rule metadata.
- YAML is loaded with `yaml.safe_load` only — no arbitrary object construction.
- No subprocess execution of rule content, no `eval()`/`exec()` on condition strings; conditions are parsed by a dedicated recursive-descent parser into AST nodes.
- No real credentials, personal data, malware or network traffic. All events are synthetic with `example.local`/`example.net` domains and RFC 5737 documentation IP ranges.

## 9. Acceptance Criteria

1. `python -m detection_toolkit.cli --help` lists all seven subcommands and exits 0.
2. `validate` passes on all bundled rules and reports precise errors on crafted invalid fixtures (missing metadata, bad level, bad condition, broken field reference, missing ATT&CK tag, duplicate ID).
3. `test` executes rules against JSONL events and computes non-trivial TP/FP/FN/TN and precision/recall/accuracy from real matches.
4. `coverage` produces tactic/category matrices and lists real detection gaps against the bundled ATT&CK catalog.
5. `export` generates Markdown, JSON and HTML reports plus per-rule Markdown documentation.
6. `python -m pytest -q` passes; exact command and output saved in `evidence/test-results.txt`.
7. CLI demonstration transcript and generated coverage reports present in `evidence/`.

## 10. Implementation Plan

1. Write `docs/DESIGN.md` and `docs/ARCHITECTURE.md` (this step).
2. Implement package modules: config/errors -> models -> loader -> validator -> sigma_engine -> attack -> datasets -> evaluator -> reporter -> cli.
3. Author `config/attack_catalog.json`, 15 rules across 5 categories, 3 JSONL datasets and `datasets/expectations.json`.
4. Write pytest suite covering validation, engine semantics, ATT&CK mapping, metrics, CLI and security (path traversal, HTML escaping, YAML safety).
5. Run tests, CLI demos and report exports; capture exact evidence.
6. Complete documentation, `.env.example`, `requirements.txt`, `LICENSE`, `CONTRIBUTING.md`, `README.md`; initialize git and commit meaningfully.

## 11. Out of Scope (v1)

Multi-event correlation (time-window joins), Sigma `near`, aggregation expressions, regular-expression modifiers, active telemetry collection, and real ATT&CK STIX feed synchronization. See `docs/LIMITATIONS.md`.
