# Known Limitations & Future Improvements

Honest documentation of what this toolkit does **not** do in v1.0.

## Detection & Evaluation Limitations

1. **Single-event evaluation only.** The engine evaluates one event at a time. Multi-event correlation, time-window thresholds (for example "5 failed logons within 10 minutes"), deduplication and stateful sequence detection are **not** supported. Rules such as `AUTH-001` therefore flag individual matching login failures rather than confirmed brute-force bursts.
2. **No real telemetry or live SIEM integration.** Datasets are fabricated JSONL records; no Windows Event Log, Sysmon, auditd, proxy or EDR ingestion is performed. Field names mimic common schemas but are not guaranteed to match a specific production deployment without mapping.
3. **Expectations are curated by hand.** `datasets/expectations.json` encodes the intended detections and deliberate gap cases for this synthetic corpus. Metrics measure consistency between rules, events and expectations — they do not prove real-world efficacy.
4. **Deliberate false negatives in the bundled library.** Eight expected events are missed by design to document concrete detection gaps:
   - `AUTH-001` misses RDP (`LogonType 10`) failed logons (`W-SEC-005`).
   - `AUTH-003` misses `Invalid user root` sshd messages (`L-AUTH-007`).
   - `PROC-001` misses the short `-e` encoded-command flag (`W-PROC-004`).
   - `PROC-003` misses `netstat -ano` because it requires `'net '` (`W-PROC-010`).
   - `PERS-003` misses service binaries created under `\Users\Public\` (`W-SYS-004`).
   - `NET-002` misses short DNS tunnel queries under the 80-character threshold (`P-DNS-003`).
   - `EXF-001` misses a 30 MB segmented upload below the 50 MB threshold (`P-009`).
   - `EXF-002` misses FTP-DATA port 20 (`P-015`).
5. **Deliberate false positives from controlled benign data.** Four benign events trigger alerts (`W-PROC-015`, `W-PROC-016`, `P-NET-005`, `P-010`) to exercise precision calculations and document tuning needs (approved encoded admin scripts, helpdesk `net share`, vendor remote support on port 4444, approved large vendor uploads).
6. **Bundled ATT&CK catalog is a static offline subset** (11 tactics, 21 techniques), not a live STIX feed. Six catalog techniques are uncovered: `T1003`, `T1005`, `T1055`, `T1070.004`, `T1082`, `T1105`; tactic `TA0009 Collection` has no rule.
7. **TN semantics are per-rule logsource scoped.** True negatives count only compatible events for each rule's logsource, avoiding inflated accuracy from unrelated telemetry.

## Sigma Subset Limitations

Supported: `selection`/`filter` named mappings, keyword lists, `and`, `or`, `not`, parentheses, `1/all/N of them`, `1/all/N of <prefix>*`, case-insensitive equality, `*` and `?` wildcards, list `IN`, `null`/absence, and `|contains`, `|startswith`, `|endswith`, `|gt`, `|gte`, `|lt`, `|lte`.

**Not supported:** `|re` regular expressions, `|base64offset`, `|expand`, `|cidr`, `|windash`, `all` / `near` modifiers, aggregation (`|count`, `|sum`), field-to-field comparisons, multi-unit `timeframe`, `level` inheritance, action / falsepositives_tuning extensions, and full Sigma v2 corpus compatibility. Unsupported modifiers are rejected by validation instead of being silently ignored.

## Operational Limitations

- Python 3.11 + PyYAML only; no packaged wheel or editable `pyproject.toml` (run with `PYTHONPATH=src` or set `MIRAGE_ROOT`).
- No SQLite persistence: outputs are report files only; no historical trend or run comparison.
- HTML reports are static, escaped documents with no JavaScript or live dashboards.
- Docker daemon was not running in the build environment; no container build was executed or verified.

## Future Improvements

- Time-window correlation engine with stateful event streams and threshold conditions.
- Sigma `|re`, `|cidr`, `|windash` and field-ref (`fieldA` compared to `fieldB`) support.
- Optional SQLite run history for tracking precision/recall regression across rule versions.
- Local STIX/ATT&CK catalog refresh script with offline checksum verification.
- Rule-to-logsource field mapping profiles for specific SIEM schemas.
