# Contributing — Mirage Threat Detection Engineering Toolkit

Thank you for your interest in improving this detection engineering toolkit.

## Scope & Ethics

- Use **synthetic or explicitly authorized local data only**. Never submit real customer telemetry, real credentials, private keys, malware samples, or results from unauthorized scanning or exploitation.
- Keep all demonstrations reproducible offline.

## Development Workflow

1. Fork or clone locally and create a feature branch from `main`.
2. Install dependencies: `pip install -r requirements.txt`.
3. Make focused changes following the module boundaries in `docs/ARCHITECTURE.md`.
4. Run the full test suite: `python -m pytest -q`. Add tests for any new rule syntax, validation check, CLI command or report format.
5. Run `python -m detection_toolkit.cli validate` and `python -m detection_toolkit.cli test` to confirm the rule library and metrics remain consistent.
6. Update `datasets/expectations.json` **only** when intentionally changing synthetic telemetry or rule behaviour, and explain why in the commit message.

## Adding a Detection Rule

- Use `python -m detection_toolkit.cli new-rule --id <ID> --title "<Title>" --category <category> --technique Txxxx`.
- Place rules in `rules/<category>/<ID>.yml`, where category is one of `authentication`, `process`, `persistence`, `network`, `exfiltration`.
- Every rule must contain `title`, `id`, `status`, `level`, `description`, `author`, `references`, `tags` (at least one `attack.tXXXX`), `logsource`, `detection` (`selection`/`filter`/`condition`), `falsepositives`, `fields`.
- Document known false positives honestly and add corresponding benign events to the synthetic datasets when feasible.
- Ensure rule IDs are unique across the library.

## Code Style

- Python 3.11, type hints where useful, dataclasses for data structures.
- No `eval`/`exec` on rule content; use `yaml.safe_load`; confine file paths to the project root; HTML-escape dynamic report content.
- Structured errors with stable codes; no stack traces in user-facing CLI output.

## Commit Messages

Use conventional prefixes such as `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `evidence:`.
