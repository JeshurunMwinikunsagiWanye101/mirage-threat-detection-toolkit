# Architecture — Mirage Threat Detection Engineering Toolkit

**Status:** v1.0 — design baseline and implemented architecture
**Author:** Mirage — Cybersecurity Analyst | SOC Operations | Digital Forensics | Detection Engineering | DevSecOps | Application Security

## 1. Architecture Overview

The toolkit is a layered, offline CLI application. All inputs are local files inside an explicit project root; all outputs are deterministic reports written to `evidence/` or a user-selected directory. No daemon, database server or outbound network connection is required.

```mermaid
flowchart LR
    subgraph INPUT["Local Inputs (Synthetic / Authorized Only)"]
        R["rules/**/*.yml<br/>Sigma-style YAML"]
        D["datasets/*.jsonl<br/>labelled events"]
        M["datasets/expectations.json<br/>expected matches"]
        C["config/attack_catalog.json<br/>offline ATT&CK reference"]
        E[".env / os.environ<br/>configuration"]
    end

    subgraph CORE["detection_toolkit package"]
        CFG["config.py<br/>Settings + logging"]
        ERR["errors.py<br/>Structured errors"]
        MOD["models.py<br/>Dataclasses"]
        LD["loader.py<br/>Safe path + bounded file IO"]
        VAL["validator.py<br/>Schema / IDs / fields"]
        ENG["sigma_engine.py<br/>Condition AST + event matcher"]
        ATK["attack.py<br/>ATT&CK mapping + gaps"]
        DS["datasets.py<br/>Events + manifest integrity"]
        EV["evaluator.py<br/>TP / FP / FN / TN + metrics"]
        RP["reporter.py<br/>MD / JSON / HTML + rule docs"]
        CLI["cli.py<br/>argparse dispatcher"]
    end

    subgraph OUTPUT["Generated Evidence"]
        TR["evidence/test-results.txt"]
        DT["evidence/demo-transcript.txt"]
        CR["evidence/coverage-report.md / .json"]
        EX["export/*.md / .json / .html"]
        RD["docs/rules/*.md"]
    end

    E --> CFG
    CFG --> CLI
    CLI --> LD
    LD --> R
    LD --> D
    LD --> M
    LD --> C
    LD --> MOD
    VAL --> MOD
    ENG --> MOD
    EV --> ENG
    EV --> DS
    ATK --> MOD
    RP --> EV
    RP --> ATK
    CLI --> VAL
    CLI --> EV
    CLI --> ATK
    CLI --> RP
    CLI --> TR
    CLI --> DT
    RP --> CR
    RP --> EX
    RP --> RD
    ERR -.-> CLI
```

## 2. Module Responsibilities

| Module | Responsibility |
|---|---|
| `config.py` | Read settings from `os.environ` / optional `.env`; default paths, file size cap, matching case sensitivity; configure timestamped stderr logging. |
| `errors.py` | `ToolkitError` hierarchy: `ConfigError`, `LoaderError`, `RuleValidationError`, `DatasetError`, `ReportError`; each carries a stable error code. |
| `models.py` | Dataclasses for rules, validation issues, events, metrics, evaluations and coverage reports; `to_dict()` serializers. |
| `loader.py` | Confine paths under project root (`resolve_within_root`), enforce byte-size cap, `yaml.safe_load`, JSON/JSONL parsing with line-numbered errors. |
| `validator.py` | Required metadata, allowed status/level, condition grammar + identifier binding, field-vocabulary validation derived from datasets, ATT&CK tag presence, cross-library duplicate ID detection. |
| `sigma_engine.py` | Tokenizer + recursive-descent parser for Sigma condition expressions; AST evaluation against a single event; field selector matching with case-insensitive equality, list IN, `*` wildcard and typed modifiers. |
| `attack.py` | Technique/tactic lookup from bundled catalog; tag parsing (`attack.tXXXX`, `attack.taXXXX`); coverage matrices by tactic and category; uncovered techniques/tactics. |
| `datasets.py` | Load labelled JSONL events; validate manifest integrity (unique IDs, expected IDs exist, rule IDs exist); filter by logsource. |
| `evaluator.py` | Execute all rules over compatible events; derive TP/FP/FN/TN from expectations; compute precision, recall, accuracy, F1 and aggregate totals. |
| `reporter.py` | Render Markdown / JSON / HTML reports, coverage reports and per-rule documentation; HTML-escape dynamic content. |
| `cli.py` | `validate`, `list`, `test`, `coverage`, `report`, `new-rule`, `export`; structured exit codes (0 success, 1 validation/evaluation failure, 2 input/config error). |

## 3. Data Flow

1. **Load:** `loader.resolve_within_root()` verifies each candidate path; YAML rules are parsed with `yaml.safe_load` into `DetectionRule` objects.
2. **Validate:** `validator` checks schema and condition AST; field names in selectors are checked against the vocabulary of events whose `logsource` matches the rule. Duplicate IDs are checked across the whole rule set.
3. **Map:** `attack` extracts `attack.tXXXX` tags and resolves names/tactics from the offline catalog, producing coverage matrices and gaps.
4. **Evaluate:** For each rule, `evaluator` selects events with a compatible `logsource` and calls `sigma_engine.evaluate_ast(ast, rule.selectors, event.data, case_sensitive=...)` on the condition AST produced by `parse_condition` (equivalently `evaluate_condition(condition, rule.selectors, event.data)`). Matched `event_id`s are diffed against `expectations.json` to compute confusion-matrix counts and derived metrics.
5. **Report:** `reporter` serializes the computed structures to Markdown, JSON and HTML; no metric is hardcoded.

## 4. Condition Grammar (EBNF)

```
condition     := or_expr
or_expr       := and_expr ('or' and_expr)*
and_expr      := not_expr ('and' not_expr)*
not_expr      := 'not' not_expr | primary
primary       := '(' condition ')' | of_expr | IDENT
of_expr       := ('1' | 'all' | INT) 'of' (IDENT | IDENT '*')
```

`1 of them` / `all of them` / `N of them` expand over the rule's detection identifiers (excluding the `condition` key); `1 of selection*` expands over identifiers matching the wildcard prefix. Identifiers may contain letters, digits, `_`, `-` and `|` (Sigma modifier suffix). Unknown identifiers are a validation error.

## 5. Field Matching Semantics

- Plain scalar value: case-insensitive string equality (or exact numeric/boolean equality when both sides are non-strings).
- List value: `IN` — any element matches.
- Wildcard value containing `*` or `?`: case-insensitive glob matching.
- `null` / `None`: field must be absent or null.
- Modifiers (suffix after `|`): `contains`, `startswith`, `endswith`, `gt`, `gte`, `lt`, `lte` (numeric or lexicographic comparison).
- All field conditions within one selector are ANDed; multiple selectors are combined only via `condition`.

## 6. Trust Boundaries & Security Controls

| Boundary | Control |
|---|---|
| CLI arguments -> filesystem | `resolve_within_root` prevents path traversal outside project root; file-size cap; no symlink escape (resolved path re-checked). |
| YAML input -> Python objects | `yaml.safe_load` only; schema check rejects non-mapping detection blocks and non-string conditions. |
| Condition string -> evaluator | Hand-written tokenizer/parser AST; no `eval`, `exec`, or shell invocation. |
| Rule/technique metadata -> HTML report | `html.escape` on every interpolated string; JSON serialization with explicit encoding. |
| Synthetic telemetry -> logs | Only rule IDs, counts and paths are logged; event payloads are never logged. |

## 7. Deployment & Environment Notes

Runs on Windows PowerShell / Python 3.11 with `PyYAML` installed. No Docker daemon is used; there is no container build in this project. All data is fabricated and uses RFC 5737 documentation IP blocks and `.example.local`/`.example.net` hostnames.
