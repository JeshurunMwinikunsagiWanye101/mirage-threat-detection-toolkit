# Security & Authorized Use — Mirage Threat Detection Engineering Toolkit

## Authorized-Use Statement

This is an **offline detection engineering training and validation toolkit**. It uses only fabricated, synthetic event telemetry stored locally in `datasets/`. It does **not** collect live logs, connect to endpoints, scan networks, exploit vulnerabilities, deliver payloads, harvest credentials, or interact with any external system.

All IP addresses are from RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and internal documentation ranges (`10.0.0.0/24`). All hostnames end in `.example.local`, `.example.net` or `.example.com`. Command lines in synthetic events are plain text strings, not executed commands.

## Threat Model & Controls

| Threat | Control implemented |
|---|---|
| Path traversal via CLI `--rule` / `--output` | `loader.resolve_within_root` resolves symlinks and requires the target to be inside the configured project root; returns structured `PATH_ESCAPE` error and exit code 2. |
| Resource exhaustion from huge input | `MIRAGE_MAX_FILE_BYTES` (default 2 MB) enforced on every YAML, JSON and JSONL file read. |
| Arbitrary code execution from YAML | `yaml.safe_load` only; `!!python/object/apply` tags fail with `YAML_PARSE_ERROR` (verified in `tests/test_validation.py`). |
| Code injection via Sigma condition strings | Hand-written tokenizer and recursive-descent parser producing an AST; no `eval`, `exec`, `compile` or shell invocation. |
| HTML/script injection in exported reports | All dynamic strings rendered through `html.escape(..., quote=True)` in `reporter.py` (verified in `tests/test_cli.py`). |
| Sensitive data in logs | Logging never prints event payloads or rule conditions; only rule IDs, counts, paths and structured error codes. |
| Secrets in repository | No API keys, tokens or real credentials; `.env.example` contains placeholders only; `.env` is git-ignored. |
| Manifest tampering / mismatched expectations | `datasets.load_expectations` verifies all referenced event IDs and rule IDs; `evaluator.dataset_integrity_checks` flags benign expectations and logsource mismatches. |

## Supported Sigma Subset (Security Boundary)

Only the documented subset in `docs/ARCHITECTURE.md` and `docs/LIMITATIONS.md` is supported. Unsupported condition operators or field modifiers are rejected by validation rather than silently ignored, preventing false confidence in a rule that the engine cannot evaluate.

## Reporting Security Issues

If you identify a security weakness in this toolkit, open a private issue with the repository owner or contact the maintainer through the Mirage portfolio channel. Do not publish exploit details for live systems.
