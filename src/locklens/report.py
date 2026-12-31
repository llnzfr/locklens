"""Text, JSON and SARIF 2.1.0 reports for locklens."""

from __future__ import annotations

import json
from typing import Any

from . import WATERMARK, __version__
from .config import Config
from .diff import severity_counts
from .rules import DEFINITIONS, RULES, SEVERITY_RANK

DISCLAIMER = (
    "Static lockfile diff only. locklens does not query registries, vulnerability "
    "databases, signatures or build systems; verify flagged changes and review "
    "unparsed lockfile sections manually."
)


def build_report(
    diff_result: dict[str, Any],
    *,
    baseline_info: dict[str, Any],
    current_info: dict[str, Any],
    config: Config,
) -> dict[str, Any]:
    findings = diff_result["findings"]
    changes = diff_result["changes"]
    counts = diff_result["counts"]
    total_changes = sum(counts[key] for key in ("added", "removed", "upgraded", "downgraded", "changed"))
    return {
        "tool": "locklens",
        "version": __version__,
        "watermark": WATERMARK,
        "standards": list(DEFINITIONS),
        "fail_on": config.fail_on,
        "disabled_rules": sorted(config.disable_rules),
        "baseline": baseline_info,
        "current": current_info,
        "changes": changes,
        "findings": findings,
        "summary": {
            "added": counts["added"],
            "removed": counts["removed"],
            "upgraded": counts["upgraded"],
            "downgraded": counts["downgraded"],
            "changed": counts["changed"],
            "unchanged": counts["unchanged"],
            "total_changes": total_changes,
            "findings": len(findings),
            "by_severity": severity_counts(findings),
        },
        "disclaimer": DISCLAIMER,
    }


def should_fail(report: dict[str, Any]) -> bool:
    threshold = report["fail_on"]
    if threshold == "none":
        return False
    minimum = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK.get(f["severity"], 0) >= minimum for f in report["findings"])


def _transition(change: dict[str, Any]) -> str:
    name = change["name"]
    before = change["version_before"]
    after = change["version_after"]
    if before is None:
        return f"{name} {after}"
    if after is None:
        return f"{name} {before}"
    if before == after:
        return f"{name}@{before}"
    return f"{name} {before} -> {after}"


def render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    severity = summary["by_severity"]
    baseline = report["baseline"]
    current = report["current"]
    lines = [
        f"locklens {report['version']} ({report['watermark']})",
        "standards: " + " · ".join(report["standards"]),
        (
            f"baseline: {baseline['path']} ({baseline['ecosystem']}, format "
            f"{baseline['format_version']}, {baseline['packages']} packages)"
        ),
        (
            f"current: {current['path']} ({current['ecosystem']}, format "
            f"{current['format_version']}, {current['packages']} packages)"
        ),
        (
            f"changes: {summary['total_changes']} ({summary['added']} added, "
            f"{summary['removed']} removed, {summary['upgraded']} upgraded, "
            f"{summary['downgraded']} downgraded, {summary['changed']} changed) · "
            f"findings: {summary['findings']} ({severity['critical']} critical, "
            f"{severity['high']} high, {severity['medium']} medium, {severity['low']} low)"
        ),
    ]
    changes = report["changes"]
    if changes:
        lines.append("")
        lines.append(f"CHANGES ({len(changes)})")
        for change in changes:
            suffix = ""
            if change["reasons"] and change["change"] == "changed":
                suffix = " [" + ", ".join(change["reasons"]) + "]"
            lines.append(f"  {change['change'].ljust(10)} {_transition(change)}{suffix}")
    findings = report["findings"]
    if findings:
        lines.append("")
        lines.append(f"FINDINGS ({len(findings)})")
        for finding in findings:
            label = finding["package"] or "(lockfile)"
            lines.append(f"  [{finding['severity'].upper()}] {finding['rule']} — {label}")
            lines.append(f"           {finding['message']}")
    lines.extend(["", "NOTE: " + report["disclaimer"]])
    return "\n".join(lines) + "\n"


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(report: dict[str, Any]) -> str:
    rule_index = {rule["id"]: index for index, rule in enumerate(RULES)}
    rules = [
        {
            "id": rule["id"],
            "name": rule["title"],
            "shortDescription": {"text": rule["title"]},
            "fullDescription": {"text": rule["description"]},
            "defaultConfiguration": {"level": _sarif_level(rule["severity"])},
            "properties": {"tags": ["lockfile", "supply-chain", rule["severity"]]},
        }
        for rule in RULES
    ]
    results = []
    for finding in report["findings"]:
        results.append(
            {
                "ruleId": finding["rule"],
                "ruleIndex": rule_index[finding["rule"]],
                "level": _sarif_level(finding["severity"]),
                "message": {"text": finding["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["path"]},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"name": finding["package"] or "(lockfile)", "kind": "package"}
                        ],
                    }
                ],
                "partialFingerprints": {"locklensFingerprint": finding["fingerprint"]},
                "properties": {
                    "severity": finding["severity"],
                    "ecosystem": finding["ecosystem"],
                    "package": finding["package"],
                    "change": finding["change"],
                    "version_before": finding["version_before"],
                    "version_after": finding["version_after"],
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "locklens",
                        "version": report["version"],
                        "informationUri": "https://github.com/llnzfr/locklens",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "watermark": WATERMARK,
                    "standards": report["standards"],
                    "summary": report["summary"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
