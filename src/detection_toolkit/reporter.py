"""Markdown, JSON and HTML report rendering plus rule documentation generation."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

import yaml

from .config import Settings
from .errors import ReportError
from .loader import resolve_within_root
from .models import DetectionRule, EvaluationReport


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def write_output(content: str, path: str | Path, settings: Settings) -> Path:
    """Write a generated report inside the configured project root."""
    target = resolve_within_root(path, settings.root, label="output path")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"Cannot write report to {target}: {exc}") from exc
    return target


def render_evaluation_markdown(report: EvaluationReport) -> str:
    lines = [
        "# Detection Evaluation Report",
        "",
        f"- Generated (UTC): `{report.generated_at}`",
        f"- Synthetic datasets: {', '.join(f'`{f}`' for f in report.dataset_files) or 'none'}",
        (
            f"- Events evaluated: **{report.total_events}** "
            f"(benign: {report.benign_events}, malicious: {report.malicious_events})"
        ),
        f"- Rules evaluated: **{len(report.rules)}**",
        "",
        "## Aggregate Metrics (computed from observed vs expected matches)",
        "",
        "| TP | FP | FN | TN | Precision | Recall | Accuracy | F1 |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|",
        (
            f"| {report.totals.tp} | {report.totals.fp} | {report.totals.fn} | {report.totals.tn} "
            f"| {_pct(report.totals.precision)} | {_pct(report.totals.recall)} "
            f"| {_pct(report.totals.accuracy)} | {_pct(report.totals.f1)} |"
        ),
        "",
        "## Per-Rule Results",
        "",
        "| Rule ID | Category | Level | TP | FP | FN | TN | Precision | Recall | Accuracy | F1 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report.rules:
        m = r.metrics
        lines.append(
            f"| `{r.rule_id}` | {r.category} | {r.level} | {m.tp} | {m.fp} | {m.fn} | {m.tn} "
            f"| {_pct(m.precision)} | {_pct(m.recall)} | {_pct(m.accuracy)} | {_pct(m.f1)} |"
        )
    lines.extend(["", "## False Positives & Missed Expectations", ""])
    any_findings = False
    for r in report.rules:
        if r.error:
            any_findings = True
            lines.append(f"- `{r.rule_id}` execution error: {r.error}")
        if r.unexpected_matches:
            any_findings = True
            lines.append(
                f"- `{r.rule_id}` unexpected (false positive) matches: "
                f"{', '.join(f'`{eid}`' for eid in r.unexpected_matches)}"
            )
        if r.missed_expected_ids:
            any_findings = True
            lines.append(
                f"- `{r.rule_id}` missed expected events (false negatives): "
                f"{', '.join(f'`{eid}`' for eid in r.missed_expected_ids)}"
            )
    if not any_findings:
        lines.append("- None: all rules matched exactly their expected events.")
    lines.append("")
    return "\n".join(lines)


def render_coverage_markdown(coverage: dict[str, Any]) -> str:
    lines = [
        "# MITRE ATT&CK Coverage & Gap Report",
        "",
        f"- Catalog: `{coverage['catalog_source']}` (version `{coverage['catalog_version']}`)",
        (
            f"- Rules: **{coverage['rule_count']}** "
            f"(mapped to known techniques: {coverage['mapped_rule_count']} / {coverage['mapped_percentage']}%)"
        ),
        (
            f"- Techniques covered: **{coverage['covered_technique_count']} / {coverage['technique_count']}** "
            f"({coverage['technique_coverage_percentage']}%)"
        ),
        f"- Tactics covered: **{coverage['covered_tactic_count']} / {coverage['tactic_count']}**",
        "",
        "## Coverage by Tactic",
        "",
        "| Tactic ID | Tactic | Covered Techniques | Total Techniques | Rules | Status |",
        "|---|---|---:|---:|---:|---|",
    ]
    for t in coverage["tactic_matrix"]:
        lines.append(
            f"| {t['id']} | {t['name']} | {t['covered_technique_count']} "
            f"| {t['technique_count']} | {len(t['rule_ids'])} "
            f"| {'Covered' if t['covered'] else 'GAP'} |"
        )
    lines.extend(["", "## Coverage by Rule Category", "", "| Category | Rules | Tactics | Techniques |", "|---|---:|---|---|"])
    for c in coverage["category_matrix"]:
        tactics_str = ", ".join(f"{k}:{v}" for k, v in c["tactics"].items()) or "—"
        lines.append(
            f"| {c['category']} | {c['rule_count']} | {tactics_str} "
            f"| {', '.join(c['technique_ids']) or '—'} |"
        )
    lines.extend(["", "## Covered Techniques", "", "| Technique | Name | Rules |", "|---|---|---|"])
    for tech in coverage["covered_techniques"]:
        lines.append(
            f"| {tech['id']} | {tech['name']} | {', '.join(f'`{r}`' for r in tech['rule_ids'])} |"
        )
    lines.extend(
        [
            "",
            "## Detection Gaps — Uncovered Techniques",
            "",
            "| Technique | Name | Tactics |",
            "|---|---|---|",
        ]
    )
    for tech in coverage["uncovered_techniques"]:
        lines.append(f"| {tech['id']} | {tech['name']} | {', '.join(tech['tactics'])} |")
    if not coverage["uncovered_techniques"]:
        lines.append("| — | All catalog techniques covered | — |")
    lines.extend(["", "## Uncovered Tactics", ""])
    if coverage["uncovered_tactics"]:
        for tid in coverage["uncovered_tactics"]:
            name = next(
                (t["name"] for t in coverage["tactic_matrix"] if t["id"] == tid), tid
            )
            lines.append(f"- {tid} — {name}")
    else:
        lines.append("- None.")
    if coverage["rules_without_attack_tag"]:
        lines.extend(
            ["", "## Rules Without ATT&CK Technique Tag", ""]
            + [f"- `{rid}`" for rid in coverage["rules_without_attack_tag"]]
        )
    if coverage["unknown_tags"]:
        lines.extend(
            ["", "## Unknown ATT&CK Tags", ""]
            + [f"- `{x['rule_id']}`: `{x['tag']}`" for x in coverage["unknown_tags"]]
        )
    lines.append("")
    return "\n".join(lines)


def render_combined_markdown(report: EvaluationReport, coverage: dict[str, Any]) -> str:
    return (
        "# Mirage Threat Detection Toolkit — Combined Report\n\n"
        "All figures are computed from live evaluation of synthetic datasets and the bundled "
        "ATT&CK catalog.\n\n"
        + render_evaluation_markdown(report)
        + "\n---\n\n"
        + render_coverage_markdown(coverage)
    )


def render_evaluation_json(report: EvaluationReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_coverage_json(coverage: dict[str, Any]) -> str:
    return json.dumps(coverage, indent=2, ensure_ascii=False) + "\n"


def render_combined_json(report: EvaluationReport, coverage: dict[str, Any]) -> str:
    return (
        json.dumps(
            {"evaluation": report.to_dict(), "coverage": coverage},
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


def _html_page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{_esc(title)}</title>
<style>
body {{ font-family: Segoe UI, Arial, sans-serif; margin: 2rem; color: #1c2430; background: #f8fafc; }}
h1, h2 {{ color: #0f172a; }}
table {{ border-collapse: collapse; background: #fff; margin: 1rem 0 2rem 0; }}
th, td {{ border: 1px solid #cbd5e1; padding: 0.45rem 0.7rem; text-align: left; }}
th {{ background: #e2e8f0; }}
code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; }}
.meta {{ color: #475569; }}
.gap {{ color: #b91c1c; font-weight: 600; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


def render_evaluation_html(report: EvaluationReport) -> str:
    t = report.totals
    rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{_esc(cell)}</td>"
            for cell in (
                r.rule_id, r.category, r.level, r.metrics.tp, r.metrics.fp,
                r.metrics.fn, r.metrics.tn, _pct(r.metrics.precision),
                _pct(r.metrics.recall), _pct(r.metrics.accuracy), _pct(r.metrics.f1),
            )
        )
        + "</tr>"
        for r in report.rules
    )
    findings = []
    for r in report.rules:
        if r.error:
            findings.append(f"<li><code>{_esc(r.rule_id)}</code>: {_esc(r.error)}</li>")
        if r.unexpected_matches:
            findings.append(
                f"<li><code>{_esc(r.rule_id)}</code> false positives: "
                f"{_esc(', '.join(r.unexpected_matches))}</li>"
            )
        if r.missed_expected_ids:
            findings.append(
                f"<li><code>{_esc(r.rule_id)}</code> false negatives: "
                f"{_esc(', '.join(r.missed_expected_ids))}</li>"
            )
    body = f"""
<h1>Detection Evaluation Report</h1>
<p class="meta">Generated (UTC): {_esc(report.generated_at)} | Events: {report.total_events}
(benign {report.benign_events}, malicious {report.malicious_events}) | Rules: {len(report.rules)}</p>
<p>Datasets: {_esc(', '.join(report.dataset_files))}</p>
<h2>Aggregate Metrics</h2>
<table>
<tr><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Precision</th><th>Recall</th><th>Accuracy</th><th>F1</th></tr>
<tr><td>{t.tp}</td><td>{t.fp}</td><td>{t.fn}</td><td>{t.tn}</td>
<td>{_pct(t.precision)}</td><td>{_pct(t.recall)}</td><td>{_pct(t.accuracy)}</td><td>{_pct(t.f1)}</td></tr>
</table>
<h2>Per-Rule Results</h2>
<table>
<tr><th>Rule ID</th><th>Category</th><th>Level</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th>
<th>Precision</th><th>Recall</th><th>Accuracy</th><th>F1</th></tr>
{rows}
</table>
<h2>False Positives &amp; Missed Expectations</h2>
<ul>{''.join(findings) if findings else '<li>None</li>'}</ul>
"""
    return _html_page("Detection Evaluation Report", body)


def render_coverage_html(coverage: dict[str, Any]) -> str:
    tactic_rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{_esc(cell)}</td>"
            for cell in (
                t["id"], t["name"], t["covered_technique_count"], t["technique_count"],
                len(t["rule_ids"]), "Covered" if t["covered"] else "GAP",
            )
        )
        + "</tr>"
        for t in coverage["tactic_matrix"]
    )
    gap_rows = "".join(
        f"<tr><td>{_esc(g['id'])}</td><td>{_esc(g['name'])}</td>"
        f"<td>{_esc(', '.join(g['tactics']))}</td></tr>"
        for g in coverage["uncovered_techniques"]
    )
    body = f"""
<h1>MITRE ATT&amp;CK Coverage &amp; Gap Report</h1>
<p class="meta">Catalog {_esc(coverage['catalog_source'])} v{_esc(coverage['catalog_version'])} |
Rules: {coverage['rule_count']} | Techniques covered: {coverage['covered_technique_count']}/{coverage['technique_count']}
({coverage['technique_coverage_percentage']}%) | Tactics covered: {coverage['covered_tactic_count']}/{coverage['tactic_count']}</p>
<h2>Coverage by Tactic</h2>
<table><tr><th>ID</th><th>Tactic</th><th>Covered Techniques</th><th>Total</th><th>Rules</th><th>Status</th></tr>
{tactic_rows}</table>
<h2>Detection Gaps — Uncovered Techniques</h2>
<table><tr><th>Technique</th><th>Name</th><th>Tactics</th></tr>{gap_rows}</table>
"""
    return _html_page("MITRE ATT&CK Coverage Report", body)


def render_combined_html(report: EvaluationReport, coverage: dict[str, Any]) -> str:
    eval_body = render_evaluation_html(report).split("<body>", 1)[1].rsplit("</body>", 1)[0]
    cov_body = render_coverage_html(coverage).split("<body>", 1)[1].rsplit("</body>", 1)[0]
    return _html_page(
        "Mirage Threat Detection Toolkit — Combined Report",
        "<h1>Mirage Threat Detection Toolkit — Combined Report</h1>"
        "<p>Metrics computed from real evaluation of synthetic datasets.</p>"
        + eval_body
        + "<hr>"
        + cov_body,
    )


def render_rule_documentation(rules: list[DetectionRule], catalog: Any = None) -> dict[str, str]:
    """Return {rule_id: markdown documentation} for every rule."""
    docs: dict[str, str] = {}
    for rule in rules:
        mapping = catalog.map_rule(rule) if catalog else None
        detection_yaml = yaml.safe_dump(rule.detection, sort_keys=False, default_flow_style=False).rstrip()
        lines = [
            f"# {rule.title}",
            "",
            f"- **ID:** `{rule.id}`",
            f"- **Category:** `{rule.category}`",
            f"- **Status:** `{rule.status}` | **Level:** `{rule.level}`",
            f"- **Author:** {rule.author}",
            f"- **Source:** `{rule.source_path}`",
            "",
            "## Description",
            "",
            rule.description,
            "",
            "## ATT&CK Mapping",
            "",
            "- Techniques: "
            + (
                ", ".join(f"`{t['id']}` {t['name']}" for t in mapping["techniques"])
                if mapping and mapping["techniques"]
                else "none"
            ),
            "- Tactics: "
            + (
                ", ".join(f"`{t['id']}` {t['name']}" for t in mapping["tactics"])
                if mapping and mapping["tactics"]
                else "none"
            ),
            "- Tags: " + ", ".join(f"`{tag}`" for tag in rule.tags),
            "",
            "## Logsource",
            "",
            "```yaml",
            yaml.safe_dump(rule.logsource, sort_keys=False, default_flow_style=False).rstrip(),
            "```",
            "",
            "## Detection",
            "",
            "```yaml",
            detection_yaml,
            "```",
            "",
            "## Fields",
            "",
            ", ".join(f"`{f}`" for f in rule.fields) or "—",
            "",
            "## Known False Positives",
            "",
        ]
        if rule.falsepositives:
            lines.extend(f"- {fp}" for fp in rule.falsepositives)
        else:
            lines.append("- None documented")
        lines.extend(["", "## References", ""])
        if rule.references:
            lines.extend(f"- {ref}" for ref in rule.references)
        else:
            lines.append("- None")
        lines.append("")
        docs[rule.id] = "\n".join(lines)
    return docs
