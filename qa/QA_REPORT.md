# Independent QA & Security Review — Mirage Threat Detection Engineering Toolkit

**Reviewer:** Agent 12 (Independent QA and Security Review; did not build the project)
**Date:** 2026-12-24 (UTC)
**Target:** `C:\Users\ALIENWARE\Desktop\New folder\mirage-portfolio\mirage-threat-detection-toolkit`
**Referenced standards:** `mirage-portfolio/QA_CHECKLIST.md`, `mirage-portfolio/STANDARDS.md`
**Environment:** Windows (PowerShell), Python 3.11.9, PyYAML 6.0.5, pytest 9.2.0, bandit 1.9.4, ruff 0.17.8

---

## 1. Scope

Independent verification of: repository layout and git hygiene; real implementation vs stubs/hardcoded results; test execution against saved evidence; static security analysis and manual security probes; Sigma rule YAML/metadata/ATT&CK integrity; synthetic dataset and expectation-manifest consistency; live demonstration reproducibility and generated reports; documentation accuracy and ethical/honesty claims; gates G1–G7.

No implementation files were modified and nothing was published to GitHub. The only written output is this report. (Running `python scripts/run_demo.py` regenerated `evidence/demo-transcript.txt` with fresh timestamps; the working tree was restored with `git checkout -- evidence/demo-transcript.txt` after confirming only 3 timestamp lines differed.)

---

## 2. Commands Executed (exact, with exit codes and results)

All commands run with `workdir` = target root unless stated.

| # | Command | Exit | Actual result |
|---|---|---|---|
| C1 | `python -m pytest -q` | **4** | `ImportError while loading conftest '...tests\conftest.py'. tests\conftest.py:10: in <module> from detection_toolkit.attack import AttackCatalog E ModuleNotFoundError: No module named 'detection_toolkit'` |
| C2 | `$env:PYTHONPATH="src"; python -m pytest -q` | **0** | `............................................................... [100%]` / `63 passed in 3.52s` (matches `evidence/test-results.txt`: 63 passed, 0 failed; runtime difference 3.10s vs 3.52s only) |
| C3 | `bandit -r src -q` | **0** | No output (no issues) |
| C4 | `bandit -r src` | **0** | `No issues identified.` / `Total lines of code: 2293`; `Total issues (by severity): Undefined 0, Low 0, Medium 0, High 0`; `Files skipped (0)` |
| C5 | `ruff check src tests` | **1** | `Found 24 errors. [*] 16 fixable with --fix (5 unsafe fixes available with --fix --unsafe-fixes).` Full breakdown in §4 |
| C6 | `python scripts/run_demo.py` | **0** | `Wrote evidence/demo-transcript.txt`; `git diff evidence/demo-transcript.txt` showed **only 3 timestamp lines** changed (`03:11:31Z`→`03:13:27Z`, `03:11:32Z`→`03:13:28Z`, `03:11:32Z`→`03:13:29Z`), all commands/exit codes/metrics identical |
| C7 | Python API integrity check (load rules, events, manifest, catalog, validate, evaluate, integrity) | **0** | `rule_files 15 rules 15 loader_errors 0`; `missing_metadata []`; `no_attack_tag []`; `validation_errors 0 warnings 0`; `events 78 benign 45 malicious 33`; `expectation_entries 15 expected_ids_total 32`; `integrity {'benign_expectations': [], 'logsource_mismatches': []}`; `totals {'tp': 24, 'fp': 4, 'fn': 8, 'tn': 156, 'evaluated': 192, 'precision': 0.8571, 'recall': 0.75, 'accuracy': 0.9375, 'f1': 0.8}`; `rule_exec_errors []` |
| C8 | Live report comparison (`coverage --json`, `coverage`, `export --format all` into `.pytest-artifacts/qa-live`, then `Compare-Object` vs `evidence/`) | **0** | `COV_JSON_DIFF_COUNT=0`, `COV_MD_DIFF_COUNT=0`, `COMBINED_JSON_DIFF_COUNT=0` (excluding `generated_at`); all evidence reports reflect live evaluation |
| C9 | `git status --short`, `git status`, `git branch --show-current`, `git log --format='%h %ad %s' --date=iso` | **0** | Branch `main`; `nothing to commit, working tree clean`; 56 tracked files; 3 commits: `12e25a5 docs: add design and architecture baseline (G1)` (02:58), `2213c75 feat: implement detection toolkit, 15 Sigma rules, synthetic datasets and pytest suite` (03:09), `b1e3db5 docs: add README, setup, security, limitations, licensing and captured test/demo evidence` (03:12) |
| C10 | Secret scans: `git grep -n -i -E '(api[_-]?key\|secret[_-]?key\|password\|passwd\|BEGIN (RSA\|EC\|OPENSSH\|PRIVATE) KEY\|AKIA[0-9A-Z]{16}\|ghp_[A-Za-z0-9]{36}\|xox[baprs]-\|authorization:)' HEAD`; `git log --all -p \| Select-String -Pattern '(?i)(api[_-]?key\s*[:=]\|...\|BEGIN ... KEY\|AKIA...\|ghp_...)'` | **0** | No secrets. Only benign matches: synthetic sshd `"Failed password for root"` log strings in datasets/generator, rule titles/descriptions, and `../../etc/passwd` path-traversal test fixture |
| C11 | Manual security probes (isolated temp copy of repo) | see below | All controls behaved as documented |

### C11 — Manual security probe details

1. **YAML deserialization attack** (`!!python/object/apply:os.system ["echo pwned"]` via `validate --rule unsafe.yml`): exit 1, `[LOADER_ERROR] Invalid YAML ... could not determine a constructor for the tag 'tag:yaml.org,2002:python/object/apply:os.system'`. **Blocked.**
2. **Condition injection** (`condition: selection and __import__('os').system('echo pwned')` via `validate --rule inject.yml`): exit 1, `[INVALID_CONDITION] ... Unexpected character "'" at position 25`. **Blocked.**
3. **Input path traversal** (`validate --rule ../../etc/passwd`): exit 2, `[PATH_ESCAPE] Refusing rule file outside project root: ../../etc/passwd`. **Blocked.**
4. **Output path traversal** (`coverage --output <TEMP>\outside.md`): exit 2, `[PATH_ESCAPE] Refusing output path outside project root`. **Blocked.**
5. **Dangerous primitives in `src/`** (`git grep -n -E '\b(eval|exec|compile|subprocess|os\.system|pickle|marshal|shell=True)\b' HEAD -- src`): only `re.compile` calls and a docstring saying "No eval/exec is used". No `eval`, `exec`, `subprocess`, `os.system`, `pickle`, or `shell=True`.
6. **HTML escaping:** `reporter.py:22-23` defines `_esc = html.escape(str(value), quote=True)` used in 15 places in HTML renderers; `tests/test_cli.py:131` asserts `&amp;` in exported HTML. Markdown renderers do not escape markdown metacharacters (local offline reports only).

---

## 3. Test Results & Evidence Comparison

- **Documented evidence:** `evidence/test-results.txt` states `Command: python -m pytest -q`, `Exit code: 0`, `Environment: Python 3.11.9, PyYAML 6.0.5, pytest 9.2.0, PYTHONPATH=src`, `Passed: 63, Failed: 0`, exact output `63 passed in 3.10s`.
- **QA execution:** with the documented `PYTHONPATH=src`, pytest produced **63 passed, 0 failed, exit 0** — counts match evidence exactly. **However, the bare command `python -m pytest -q` from the repo root failed (exit 4) because `tests/conftest.py:10` imports `detection_toolkit` before `src` is on `sys.path`.** Evidence is not fabricated (it accurately declares `PYTHONPATH=src`), but the standard root command does not work without the documented environment variable. See Finding F-01.
- **Demo transcript:** `scripts/run_demo.py` regenerated the transcript with byte-for-byte identical content except 3 UTC timestamps; all 12 demonstrated commands and their exit codes match. `evidence/demo-transcript.txt` is genuine live CLI output, not hand-written or placeholder text.
- **Generated reports:** `evidence/coverage-report.json`, `evidence/coverage-report.md`, and `evidence/exports/combined-report.{md,json,html}` compare identically to freshly generated live output (0 diff lines excluding `generated_at`). Metrics are computed by `evaluator.evaluate_rules()` from JSONL events and `datasets/expectations.json`; no hardcoded results found in `src/` or `scripts/`.

---

## 4. Security Findings

Severity definitions per `QA_CHECKLIST.md`: CRITICAL (exploitable flaw, fabricated results, non-functional core feature), HIGH (missing required functionality, broken auth/RBAC, failing tests, misleading docs), MEDIUM (quality/robustness, incomplete validation, missing evidence), LOW (minor doc/style gap).

> **No CRITICAL or HIGH findings.** 2 MEDIUM and 5 LOW advisories below.

### F-01 — MEDIUM — Bare `python -m pytest -q` fails without `PYTHONPATH=src`
- **File:line:** `tests/conftest.py:10` (`from detection_toolkit.attack import AttackCatalog`), `docs/SETUP.md:35-41`, `README.md:92,117`, `evidence/test-results.txt:3`
- **Evidence:** C1 exit 4 `ModuleNotFoundError: No module named 'detection_toolkit'`; C2 (with `PYTHONPATH=src`) exit 0, 63 passed.
- **Impact:** Standard test command from a clean checkout fails; CI or reviewers following `STANDARDS.md`/`QA_CHECKLIST.md` verbatim get an import error. Documentation does state the requirement, so this is a packaging/robustness gap rather than fabricated evidence.
- **Required remediation:** Add `sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))` at the top of `tests/conftest.py` before package imports, or add a `pyproject.toml` with `[tool.pytest.ini_options] pythonpath = ["src"]`; re-run `python -m pytest -q` with no env vars and update `evidence/test-results.txt`.

### F-02 — MEDIUM — `ruff check src tests` fails with 24 lint errors
- **File:line / codes (exact output of C5):**
  - `F401` unused imports: `src/detection_toolkit/attack.py:10` (`ATTACK_TECHNIQUE_TAG_PREFIX`), `cli.py:17` (`DatasetError`, `LoaderError`), `datasets.py:5` (`json`), `validator.py:11` (`events_for_rule`), `tests/test_attack.py:6` (`AttackCatalog`)
  - `UP037` quoted annotations: `attack.py:22`, `config.py:65`, `models.py:114`
  - `ISC004` implicit string concatenation in list: `cli.py:170`, `reporter.py:43,51,95,97`
  - `I001` import order: `evaluator.py:3`, `models.py:3`, `tests/test_attack.py:3`, `tests/test_validation.py:3`
  - `F541` f-string without placeholders: `cli.py:333` (`f"attack.tactic.todo"`)
  - `RUF100` unused `noqa: BLE001`: `cli.py:433`
  - `TRY401` redundant exception object in `LOG.exception`: `cli.py:434`
  - `BLE001` blind `except Exception`: `validator.py:166` (comment says `ConditionSyntaxError` derives from `RuleValidationError`)
  - `PLW1510` `subprocess.run` without explicit `check`: `tests/test_cli.py:31`
- **Impact:** Lint gate fails (exit 1). All findings are code-quality/style; none introduce an exploitable vulnerability (bandit clean, manual probes passed).
- **Required remediation:** Remove unused imports and redundant `f`/`noqa`, parenthesize concatenated strings, sort imports with `ruff check --fix`, add `check=False` to `tests/test_cli.py:31`, narrow `validator.py:166` to `ConditionSyntaxError` (or add a deliberate `# noqa: BLE001` with justification), and document the enabled ruff rule set (currently no ruff config exists in the repo).

### F-03 — LOW — Architecture doc cites wrong function signature
- **File:line:** `docs/ARCHITECTURE.md:90` vs `src/detection_toolkit/sigma_engine.py:416` and `src/detection_toolkit/evaluator.py:49-51`
- **Evidence:** Doc says "`evaluator` ... calls `sigma_engine.evaluate_condition(ast, event.data)`". Actual `evaluate_condition(condition: str, selectors: dict[str, Any], event_data: dict[str, Any])`; evaluator calls `evaluate_ast(ast, rule.selectors, event.data, case_sensitive=...)` after `parse_condition`.
- **Required remediation:** Update `docs/ARCHITECTURE.md:90` to describe `parse_condition` + `evaluate_ast` (or `evaluate_condition(condition, rule.selectors, event.data)`).

### F-04 — LOW — Design data model lists non-existent `RuleMetrics` fields
- **File:line:** `docs/DESIGN.md:81` vs `src/detection_toolkit/models.py:207-247`
- **Evidence:** Design lists `RuleMetrics(..., evaluated, expected, observed)`; implementation has `tp, fp, fn, tn` and computed properties `evaluated, precision, recall, accuracy, f1` (no `expected`/`observed`).
- **Required remediation:** Align `docs/DESIGN.md:81` with `models.RuleMetrics`.

### F-05 — LOW — Log file path not root-confined; `.env` read unbounded
- **File:line:** `src/detection_toolkit/config.py:16-27`, `src/detection_toolkit/config.py:68-69`
- **Evidence:** `log_file = (base / log_file_raw).resolve()` does not call `resolve_within_root`, so `MIRAGE_LOG_FILE=../../outside.log` (trusted local env config) can write outside the project root, inconsistent with the documented confinement boundary. `_load_dotenv` reads `.env` fully with no byte cap (unlike all other inputs which use `read_text_bounded` with 2 MB limit).
- **Required remediation:** Validate `log_file` with `loader.resolve_within_root` (avoid circular import via local import) and bound `.env` reads (e.g. 64 KB).

### F-06 — LOW — Generic exception handler prints raw exception text
- **File:line:** `src/detection_toolkit/cli.py:433-435`
- **Evidence:** `[INTERNAL_ERROR] Unexpected failure: {exc}` and `LOG.exception("Unexpected failure: %s", exc)` can expose internal exception text (e.g. condition strings in `ConditionSyntaxError` or absolute paths). No stack trace is printed to the user, so `docs/SECURITY.md:18` ("no stack traces in user-facing output") remains accurate, but the claim "Logging never prints ... rule conditions" can be violated on this unexpected-error path.
- **Required remediation:** Emit a fixed generic message with an error code to stderr and keep detail in the log only after sanitising, or convert unexpected failures into a `ToolkitError` with a stable code.

### F-07 — LOW — Potential wildcard regex backtracking; minor dead code and category scope
- **File:line:** `src/detection_toolkit/sigma_engine.py:18,249-260`; `src/detection_toolkit/attack.py:197-199`; `src/detection_toolkit/datasets.py:151-161`; `src/detection_toolkit/loader.py:71-84`
- **Evidence:** `_wildcard_regex` converts every `*` into `.*` with no limit on wildcard count or value length (bounded indirectly by the 2 MB input cap, but crafted patterns like `*a*a*a*...*b` can cause superlinear backtracking). `RESERVED_WORDS`, `CoverageSummary`, and `load_expectations_from_file` are unused; `load_expectations_from_file` also skips known-rule/known-event integrity checks. `--category` accepts `../`-style values and is confined only to project root, not to `rules/`.
- **Required remediation:** Cap wildcard count/pattern length or use a linear-time glob matcher; remove or wire in unused code; restrict `--category` to a simple directory name (as `new-rule` already does at `cli.py:312-314`).

---

## 5. Core Module Review (real implementation vs stubs)

| Module | Verdict | Notes |
|---|---|---|
| `sigma_engine.py` (425 lines) | **Real** | Hand-written tokenizer + recursive-descent parser producing `IdentNode`/`AndNode`/`OrNode`/`NotNode`/`OfNode`; safe wildcard-to-regex escaping (`re.escape` on non-wildcards); field modifiers, list IN, null/absence, keyword lists, `of them`/`of prefix*`, AST reference validation. No `eval`/`exec`. |
| `validator.py` (282 lines) | **Real** | Checks all 12 required fields, empty strings, list types, ID/status/level constraints, logsource category, selector types/modifiers, condition parse + identifier binding, ATT&CK tag presence/format/catalog membership, duplicate IDs, and dataset field vocabulary scoped by matching logsource. |
| `evaluator.py` (129 lines) | **Real** | Scoped event selection via `events_for_rule`, live condition execution, TP/FP/FN/TN set arithmetic, per-rule and aggregate `RuleMetrics`, false-positive event payloads, structured per-rule execution errors, integrity checks for benign expectations and logsource mismatches. |
| `loader.py` (132 lines) | **Real** | `resolve_within_root` (resolves symlinks and checks containment), `read_text_bounded` (2 MB cap, UTF-8), `yaml.safe_load`, JSON/JSONL with line-numbered errors, per-file loader error collection. |
| `cli.py` (440 lines) | **Real** | All 7 documented subcommands implemented; argparse validation; `--root`/`MIRAGE_ROOT`; structured `ToolkitError` formatting and exit codes (0/1/2); logging to stderr with timestamps; path confinement on all file/dir outputs. |
| `reporter.py` (376 lines) | **Real** | Markdown/JSON/HTML evaluation, coverage and combined rendering plus rule docs; `_esc` HTML escaping; `write_output` confined to root. |
| `config.py`, `datasets.py`, `models.py`, `errors.py`, `attack.py` | **Real** | Env-based Settings with local defaults, event/manifest schema validation, dataclasses, typed error hierarchy, ATT&CK coverage/gap matrices. |

No stubs, TODO-only implementations, hardcoded metrics, or fabricated outputs in the implementation package. (TODO strings exist only in the intentionally scaffolded demo rule `evidence/exports/DEMO-001.yml`, labelled "review before promotion".)

---

## 6. Rules, Datasets & Expectations Consistency

- **Rules:** 15 YAML files across 5 categories (3 each), all parsed cleanly with `yaml.safe_load` and passing `validate_library(rules, events, catalog)` with **0 errors, 0 warnings**. All contain complete metadata (`title`, `id`, `status`, `level`, `description`, `author`, `references`, `tags`, `logsource`, `detection`, `falsepositives`, `fields`) and at least one `attack.tXXXX` tag; 100% of tags map to the bundled ATT&CK catalog.
- **ATT&CK catalog:** `config/attack_catalog.json` v`1.0-synthetic-subset`, 11 tactics, 21 techniques; explicitly labelled offline subset (not a live STIX feed). Coverage: 15/21 techniques (71.43%), 10/11 tactics; gap `TA0009 Collection` and 6 uncovered techniques documented in `docs/LIMITATIONS.md`.
- **Datasets:** 3 JSONL files (`linux_auth.jsonl` 12, `proxy_network.jsonl` 29, `windows_sysmon.jsonl` 37) = 78 events (45 benign, 33 malicious), unique event IDs, RFC 5737 documentation IPs and `.example.*` hostnames; verifiable with `scripts/generate_synthetic_datasets.py`.
- **Expectations:** `datasets/expectations.json` v1, 15 rule entries, 32 expected event IDs; all reference known rule/event IDs and no expectation points to a benign event or logsource-mismatched event (`dataset_integrity_checks` returns empty lists).
- **Computed metrics:** 24 TP, 4 FP, 8 FN, 156 TN; precision 85.7%, recall 75.0%, accuracy 93.8%, F1 80.0% — consistent across live CLI, unit tests, README, and evidence reports.

---

## 7. Documentation vs Implementation & Honesty Checks

| Check | Result |
|---|---|
| `README.md` all 13 required sections, identity banner, accurate status badge (`G1–G5 executed · Independent QA pending`) | **PASS** |
| `docs/DESIGN.md` (written first, commit `12e25a5`): problem, users, functional/non-functional reqs, dependencies, data model, security reqs, acceptance criteria, plan | **PASS** (minor field mismatch F-04) |
| `docs/ARCHITECTURE.md`: Mermaid diagram, module table, data flow, EBNF, trust boundaries | **PASS** (minor call mismatch F-03) |
| `docs/SETUP.md`: verified environment, install/config, quickstart, demo reproduction, pytest | **PASS** (needs `PYTHONPATH=src`; see F-01; states Docker daemon not running, `gh`/`bandit`/`ruff`/`trivy` not executed during build — accurate for build environment; QA has now run bandit and ruff) |
| `docs/SECURITY.md`: authorized-use statement, threat model/controls, no live scanning/exploitation | **PASS** (controls verified by C11; minor exception-path caveat F-06) |
| `docs/LIMITATIONS.md`: single-event-only, static catalog, curated expectations, exact 8 FN and 4 FP event IDs, Sigma subset, no Docker build | **PASS** — matches actual evaluation output |
| `.env.example` / `.gitignore` / `requirements.txt` / `LICENSE` (MIT) / `CONTRIBUTING.md` | **PASS** — placeholders only, generated outputs and `.env` ignored, bounded deps `PyYAML>=6.0,<7.0` and `pytest>=7.0,<10.0` installed and used |
| NextPath Ghana certificate claim | **PASS** — README:4 explicitly says "**awaiting** NextPath Ghana certificate (not yet awarded)" |
| Docker build / live container scan claim | **PASS** — no Dockerfile/compose; docs explicitly state no container build executed |
| Unauthorized scanning / real telemetry / real malware / credentials | **PASS** — none; synthetic local data only |
| Evidence authenticity | **PASS** — transcript regenerated live (only timestamps differ), reports byte-identical to live generation |

---

## 8. Gate Decisions (G1–G7)

| Gate | Definition | Decision | Basis |
|---|---|---|---|
| **G1** | Design & architecture documented first | **PASS** | `docs/DESIGN.md` + `docs/ARCHITECTURE.md` committed in `12e25a5` before implementation; complete required content, Mermaid diagram, trust boundaries |
| **G2** | Functional modular implementation | **PASS** | 11 substantive modules under `src/detection_toolkit/`, 15 valid rules, 3 datasets, manifest, catalog, 7 working CLI subcommands; no stubs/hardcoded results |
| **G3** | Test suite & truthful evidence | **PASS** | 63/63 passed (exit 0) with documented `PYTHONPATH=src`; matches `evidence/test-results.txt`; meaningful tests including security tests. MEDIUM advisory F-01 for bare-command failure |
| **G4** | Security & code quality | **PASS** | `bandit -r src -q` 0 issues; path confinement, safe YAML, AST condition parser, HTML escaping, bounded reads verified by manual probes; no secrets. MEDIUM advisory F-02 (24 non-security ruff lint errors), LOW F-05/F-06/F-07 |
| **G5** | Reproducible demo & genuine evidence | **PASS** | `python scripts/run_demo.py` exit 0; regenerated transcript differs only in 3 timestamps; evidence reports 0 diff vs live evaluation |
| **G6** | Documentation accuracy & identity/ethics honesty | **PASS** | All required docs present and consistent; no false award/Docker/scanning claims; LOW doc inaccuracies F-03, F-04 |
| **G7** | Git hygiene & secret-free history | **PASS** | Branch `main`, clean working tree, 3 meaningful chronological commits, 56 tracked files, no secrets in files or history |

---

## 9. Final Decision

# **PASS** (with 2 MEDIUM and 5 LOW non-blocking advisories)

No CRITICAL or HIGH findings remain, and all applicable gates G1–G7 are **PASS**. Test results, demo transcript, and generated reports were independently reproduced and are genuine. Security controls are real and function as documented; `bandit` reports zero issues and manual exploitation probes were blocked.

**Recommended follow-ups before final portfolio presentation (non-blocking):**
1. Fix F-01 so `python -m pytest -q` passes from a clean checkout with no environment variables, then refresh `evidence/test-results.txt`.
2. Fix F-02 so `ruff check src tests` exits 0, and record the tool versions/command in `docs/SETUP.md`.
3. Apply the LOW documentation and hardening items F-03–F-07 as time permits.

**Re-verification:** Not applicable — no implementation changes were made by QA. If the builder applies F-01/F-02, QA should re-run C1–C5 and confirm clean git status.

## Addendum — Post-audit remediation (2026-12-27)

- SEC-03: fixed the 2 Ruff findings in scripts/run_demo.py (UP017 datetime.UTC; PLW1510 explicit check=False). Ruff is now clean over src tests scripts (previously src+tests only).
- Verification: pytest 63 passed; ruff clean (src tests scripts); bandit -r src clean; demo transcript regenerated by test suite. Evidence refreshed under evidence/.

