"""Lockfile diff engine and risk rules."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from .config import Config
from .parsers import Lockfile
from .rules import RULES_BY_ID, SEVERITY_ORDER
from .versions import (
    compare_versions,
    integrity_is_weak,
    is_pinned_vcs_source,
    is_prerelease,
    is_vcs_source,
    parse_semver,
)

SEMVER_ECOSYSTEMS = ("npm", "pnpm", "cargo")


def fingerprint(
    rule_id: str,
    ecosystem: str,
    package: str,
    version_before: str | None,
    version_after: str | None,
    change: str,
) -> str:
    payload = "|".join(
        [rule_id, ecosystem, package, version_before or "", version_after or "", change]
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _group_by_name(packages: dict[str, dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
    grouped: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for record in packages.values():
        grouped[record["name"]][record["version"]] = record
    return dict(grouped)


def _is_insecure_source(source: str | None) -> bool:
    if not isinstance(source, str):
        return False
    text = source.strip().lower()
    return text.startswith(("http://", "git://", "git+http://", "hg+http://", "svn+http://"))


def _metadata_reasons(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if old["source"] != new["source"]:
        if old["source"] and new["source"]:
            reasons.append("source_changed")
        elif old["source"]:
            reasons.append("source_dropped")
        else:
            reasons.append("source_added")
    if old["integrity"] != new["integrity"]:
        if old["integrity"] and new["integrity"]:
            reasons.append("integrity_changed")
        elif old["integrity"]:
            reasons.append("integrity_dropped")
        else:
            reasons.append("integrity_added")
    if old["dev"] != new["dev"]:
        reasons.append("dev_changed")
    if old["optional"] != new["optional"]:
        reasons.append("optional_changed")
    if old["peer"] != new["peer"]:
        reasons.append("peer_changed")
    if old["requires_build"] != new["requires_build"]:
        reasons.append("build_script_changed")
    if old["marker"] != new["marker"]:
        reasons.append("marker_changed")
    if old["deps"] is not None and new["deps"] is not None and old["deps"] != new["deps"]:
        reasons.append("dependencies_changed")
    return sorted(reasons)


def _change(
    name: str, change: str, before: str | None, after: str | None, reasons: list[str], ecosystem: str
) -> dict[str, Any]:
    return {
        "name": name,
        "ecosystem": ecosystem,
        "change": change,
        "version_before": before,
        "version_after": after,
        "reasons": sorted(reasons),
    }


def diff_lockfiles(
    baseline: Lockfile,
    current: Lockfile,
    config: Config,
    *,
    baseline_path: str = "baseline",
    current_path: str = "current",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    counts = {
        "added": 0,
        "removed": 0,
        "upgraded": 0,
        "downgraded": 0,
        "changed": 0,
        "unchanged": 0,
    }
    disabled = set(config.disable_rules)
    ecosystem = current.ecosystem

    def add(
        rule_id: str,
        message: str,
        *,
        package: str = "",
        change: str = "",
        before: str | None = None,
        after: str | None = None,
    ) -> None:
        if rule_id in disabled:
            return
        rule = RULES_BY_ID[rule_id]
        findings.append(
            {
                "rule": rule_id,
                "title": rule["title"],
                "severity": rule["severity"],
                "message": message,
                "path": current_path,
                "ecosystem": ecosystem,
                "package": package,
                "change": change,
                "version_before": before,
                "version_after": after,
                "fingerprint": fingerprint(rule_id, ecosystem, package, before, after, change),
            }
        )

    if baseline.ecosystem != current.ecosystem:
        add(
            "ecosystem-mismatch",
            f"Baseline is {baseline.ecosystem} but current is {current.ecosystem}; compare matching ecosystems.",
            change="ecosystem",
        )
        findings.sort(key=_finding_sort_key)
        return {"changes": [], "findings": findings, "counts": counts}

    if baseline.format_version != current.format_version:
        add(
            "lockfile-format-changed",
            f"Lockfile format version changed from {baseline.format_version} to {current.format_version}.",
            change="lockfile-format",
        )

    semver_ecosystem = ecosystem in SEMVER_ECOSYSTEMS

    def current_checks(
        record: dict[str, Any],
        change: str,
        before: str | None,
        after: str | None,
        *,
        include_non_semver: bool,
        include_missing_integrity: bool,
    ) -> None:
        name = record["name"]
        version = record["version"]
        source = record.get("source")
        if source:
            if _is_insecure_source(source):
                add(
                    "insecure-source",
                    f"{name}@{version} resolves from insecure source {source!r}.",
                    package=name,
                    change=change,
                    before=before,
                    after=after,
                )
            if is_vcs_source(source) and not is_pinned_vcs_source(source):
                add(
                    "unpinned-vcs-source",
                    f"{name}@{version} resolves from VCS source {source!r} without a full 40-hex commit.",
                    package=name,
                    change=change,
                    before=before,
                    after=after,
                )
        if integrity_is_weak(record.get("integrity")):
            add(
                "weak-integrity",
                f"{name}@{version} uses weak integrity {record['integrity']!r} without a stronger hash.",
                package=name,
                change=change,
                before=before,
                after=after,
            )
        if include_non_semver and semver_ecosystem and parse_semver(version) is None:
            add(
                "non-semver-version",
                f"{name}@{version} is not valid SemVer.",
                package=name,
                change=change,
                before=before,
                after=after,
            )
        if include_missing_integrity and not record.get("integrity"):
            add(
                "missing-integrity",
                f"{name}@{version} has no integrity value.",
                package=name,
                change=change,
                before=before,
                after=after,
            )

    def same_version_findings(
        name: str, version: str, old: dict[str, Any], new: dict[str, Any], reasons: list[str]
    ) -> None:
        before = after = version
        if "integrity_changed" in reasons:
            add(
                "integrity-changed",
                f"{name}@{version} changed integrity from {old['integrity']!r} to {new['integrity']!r}.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if "integrity_dropped" in reasons:
            add(
                "integrity-dropped",
                f"{name}@{version} lost its integrity value.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if "source_changed" in reasons:
            add(
                "source-changed",
                f"{name}@{version} changed source from {old['source']!r} to {new['source']!r}.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if "source_dropped" in reasons:
            add(
                "source-dropped",
                f"{name}@{version} lost its source value.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if new["requires_build"] and not old["requires_build"]:
            add(
                "install-script-added",
                f"{name}@{version} gained an install script or build flag.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if old["dev"] and not new["dev"]:
            add(
                "dev-dependency-promoted",
                f"{name}@{version} is no longer marked dev-only.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if old["optional"] and not new["optional"]:
            add(
                "optional-dependency-required",
                f"{name}@{version} is no longer marked optional.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        if old["deps"] is not None and new["deps"] is not None and old["deps"] != new["deps"]:
            add(
                "dependency-edges-changed",
                f"{name}@{version} changed its declared dependency names.",
                package=name,
                change="changed",
                before=before,
                after=after,
            )
        current_checks(
            new,
            "changed",
            before,
            after,
            include_non_semver=False,
            include_missing_integrity=False,
        )

    def version_change_findings(
        change_type: str, old: dict[str, Any], new: dict[str, Any]
    ) -> None:
        name = new["name"]
        before = old["version"]
        after = new["version"]
        old_semver = parse_semver(before)
        new_semver = parse_semver(after)
        if change_type == "downgraded":
            add(
                "package-downgraded",
                f"{name} downgraded from {before} to {after}.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        elif change_type == "upgraded" and old_semver is not None and new_semver is not None:
            if new_semver[0] > old_semver[0]:
                add(
                    "major-upgrade",
                    f"{name} upgraded across a major version from {before} to {after}.",
                    package=name,
                    change=change_type,
                    before=before,
                    after=after,
                )
            elif (
                old_semver[0] == 0
                and new_semver[0] == 0
                and old_semver[1] != new_semver[1]
            ):
                add(
                    "zero-major-minor-change",
                    f"{name} changed 0.x minor version from {before} to {after}.",
                    package=name,
                    change=change_type,
                    before=before,
                    after=after,
                )
        if is_prerelease(after) and not is_prerelease(before):
            add(
                "prerelease-introduced",
                f"{name} moved from {before} to prerelease {after}.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        if old["integrity"] and new["integrity"] and old["integrity"] == new["integrity"]:
            add(
                "integrity-reused-across-versions",
                f"{name} kept integrity {new['integrity']!r} across versions {before} and {after}.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        if new["requires_build"] and not old["requires_build"]:
            add(
                "install-script-added",
                f"{name}@{after} gained an install script or build flag.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        if old["dev"] and not new["dev"]:
            add(
                "dev-dependency-promoted",
                f"{name}@{after} is no longer marked dev-only.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        if old["optional"] and not new["optional"]:
            add(
                "optional-dependency-required",
                f"{name}@{after} is no longer marked optional.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        if old["deps"] is not None and new["deps"] is not None and old["deps"] != new["deps"]:
            add(
                "dependency-edges-changed",
                f"{name} changed declared dependency names while moving from {before} to {after}.",
                package=name,
                change=change_type,
                before=before,
                after=after,
            )
        current_checks(
            new,
            change_type,
            before,
            after,
            include_non_semver=True,
            include_missing_integrity=True,
        )

    def added_findings(new: dict[str, Any]) -> None:
        name = new["name"]
        after = new["version"]
        if is_prerelease(after):
            add(
                "prerelease-introduced",
                f"{name}@{after} is a new prerelease dependency.",
                package=name,
                change="added",
                before=None,
                after=after,
            )
        if new["requires_build"]:
            add(
                "install-script-added",
                f"{name}@{after} is new and has an install script or build flag.",
                package=name,
                change="added",
                before=None,
                after=after,
            )
        current_checks(
            new,
            "added",
            None,
            after,
            include_non_semver=True,
            include_missing_integrity=True,
        )

    base_by_name = _group_by_name(baseline.packages)
    current_by_name = _group_by_name(current.packages)

    for name in sorted(set(base_by_name) | set(current_by_name)):
        old_versions = base_by_name.get(name, {})
        new_versions = current_by_name.get(name, {})
        exact = sorted(set(old_versions) & set(new_versions))
        for version in exact:
            old_record = old_versions[version]
            new_record = new_versions[version]
            reasons = _metadata_reasons(old_record, new_record)
            if not reasons:
                counts["unchanged"] += 1
                continue
            counts["changed"] += 1
            changes.append(_change(name, "changed", version, version, reasons, ecosystem))
            same_version_findings(name, version, old_record, new_record, reasons)

        old_remaining = sorted(set(old_versions) - set(exact))
        new_remaining = sorted(set(new_versions) - set(exact))
        pairs: list[tuple[str, str]] = []
        if len(old_remaining) == 1 and len(new_remaining) == 1:
            pairs.append((old_remaining.pop(), new_remaining.pop()))
        else:
            def major_key(version: str):
                parsed = parse_semver(version)
                return ("semver", parsed[0]) if parsed is not None else ("raw", version)

            old_by_major: dict[Any, list[str]] = defaultdict(list)
            new_by_major: dict[Any, list[str]] = defaultdict(list)
            for version in old_remaining:
                old_by_major[major_key(version)].append(version)
            for version in new_remaining:
                new_by_major[major_key(version)].append(version)
            for key in sorted(set(old_by_major) & set(new_by_major), key=str):
                if len(old_by_major[key]) == 1 and len(new_by_major[key]) == 1:
                    old_version = old_by_major[key][0]
                    new_version = new_by_major[key][0]
                    pairs.append((old_version, new_version))
                    old_remaining.remove(old_version)
                    new_remaining.remove(new_version)

        for old_version, new_version in sorted(pairs):
            old_record = old_versions[old_version]
            new_record = new_versions[new_version]
            comparison = compare_versions(old_version, new_version)
            change_type = "upgraded" if comparison < 0 else "downgraded" if comparison > 0 else "changed"
            counts[change_type] += 1
            changes.append(
                _change(name, change_type, old_version, new_version, ["version_changed"], ecosystem)
            )
            version_change_findings(change_type, old_record, new_record)

        for old_version in sorted(old_remaining):
            counts["removed"] += 1
            changes.append(_change(name, "removed", old_version, None, [], ecosystem))
        for new_version in sorted(new_remaining):
            counts["added"] += 1
            changes.append(_change(name, "added", None, new_version, [], ecosystem))
            added_findings(new_versions[new_version])

    for name in sorted(set(base_by_name) | set(current_by_name)):
        base_count = len(base_by_name.get(name, {}))
        current_count = len(current_by_name.get(name, {}))
        if base_count > 0 and current_count > base_count:
            add(
                "version-fanout-increased",
                f"{name} now has {current_count} distinct versions (baseline had {base_count}).",
                package=name,
                change="version-fanout",
                before=str(base_count),
                after=str(current_count),
            )

    changes.sort(
        key=lambda item: (
            item["name"],
            item["version_before"] or "",
            item["version_after"] or "",
            item["change"],
        )
    )
    findings.sort(key=_finding_sort_key)
    return {"changes": changes, "findings": findings, "counts": counts}


def _finding_sort_key(finding: dict[str, Any]) -> tuple:
    return (
        SEVERITY_ORDER.get(finding["severity"], 99),
        finding["package"],
        finding["rule"],
        finding["version_before"] or "",
        finding["version_after"] or "",
        finding["message"],
    )


def severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {key: 0 for key in SEVERITY_ORDER}
    for finding in findings:
        if finding["severity"] in counts:
            counts[finding["severity"]] += 1
    return counts
