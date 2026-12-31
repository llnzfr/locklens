"""Lockfile parsers for npm, pnpm, PEP 751 pylock, Cargo and go.sum."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rules import ECOSYSTEMS

GO_HASH_RE = re.compile(r"^h1:[A-Za-z0-9+/=]+$")
GO_VERSION_RE = re.compile(r"^v[^\s]+$")


class LockfileError(ValueError):
    """Raised when a lockfile cannot be detected, read or parsed."""


@dataclass
class Lockfile:
    ecosystem: str
    format_version: str
    packages: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def make_record(
    name: str,
    version: str,
    *,
    source: str | None = None,
    integrity: str | None = None,
    dev: bool = False,
    optional: bool = False,
    peer: bool = False,
    requires_build: bool = False,
    marker: str | None = None,
    deps: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "source": source,
        "integrity": integrity,
        "dev": bool(dev),
        "optional": bool(optional),
        "peer": bool(peer),
        "requires_build": bool(requires_build),
        "marker": marker,
        "deps": tuple(sorted(deps)) if deps is not None else None,
    }


def _merge_integrity(left: str | None, right: str | None) -> str | None:
    if not left:
        return right
    if not right:
        return left
    if left == right:
        return left
    tokens = sorted(set(left.split(";")) | set(right.split(";")))
    return ";".join(tokens)


def add_record(packages: dict[str, dict[str, Any]], record: dict[str, Any]) -> None:
    key = f"{record['name']}@{record['version']}"
    existing = packages.get(key)
    if existing is None:
        packages[key] = record
        return
    existing["source"] = existing["source"] or record["source"]
    existing["integrity"] = _merge_integrity(existing["integrity"], record["integrity"])
    existing["dev"] = existing["dev"] or record["dev"]
    existing["optional"] = existing["optional"] or record["optional"]
    existing["peer"] = existing["peer"] or record["peer"]
    existing["requires_build"] = existing["requires_build"] or record["requires_build"]
    if record["marker"]:
        markers = sorted(set(filter(None, [existing["marker"], record["marker"]])))
        existing["marker"] = " | ".join(markers) if markers else None
    if record["deps"] is not None:
        if existing["deps"] is None:
            existing["deps"] = record["deps"]
        else:
            existing["deps"] = tuple(sorted(set(existing["deps"]) | set(record["deps"])))


def _nonempty_str(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _bool_true(entry: dict[str, Any], *keys: str) -> bool:
    for key in keys:
        value = entry.get(key)
        if value is True:
            return True
        if isinstance(value, str) and value.strip().lower() == "true":
            return True
    return False


# ---------------------------------------------------------------------------
# npm package-lock


def parse_npm(text: str) -> Lockfile:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"invalid JSON in npm lockfile: {exc}") from exc
    if not isinstance(data, dict):
        raise LockfileError("npm lockfile root must be a JSON object")
    version = data.get("lockfileVersion")
    if version not in (1, 2, 3):
        raise LockfileError(f"unsupported or missing npm lockfileVersion {version!r}")
    packages: dict[str, dict[str, Any]] = {}
    format_version = str(version)

    packages_map = data.get("packages")
    if version in (2, 3) and isinstance(packages_map, dict):
        for key, entry in sorted(packages_map.items()):
            if key == "":
                continue
            if not isinstance(entry, dict):
                raise LockfileError(f"npm package entry {key!r} must be a JSON object")
            if entry.get("link") is True:
                continue
            name = _nonempty_str(entry.get("name"))
            if name is None:
                marker = "node_modules/"
                position = key.rfind(marker)
                if position != -1:
                    name = key[position + len(marker):].strip("/") or None
            if name is None:
                continue
            version_value = _nonempty_str(entry.get("version"))
            if version_value is None:
                continue
            dep_names: tuple[str, ...] | None = None
            has_dep_map = isinstance(entry.get("dependencies"), dict) or isinstance(
                entry.get("optionalDependencies"), dict
            )
            if has_dep_map:
                found: set[str] = set()
                for dep_key in ("dependencies", "optionalDependencies"):
                    dep_map = entry.get(dep_key)
                    if isinstance(dep_map, dict):
                        found.update(str(name) for name in dep_map)
                dep_names = tuple(sorted(found))
            add_record(
                packages,
                make_record(
                    name,
                    version_value,
                    source=_nonempty_str(entry.get("resolved")),
                    integrity=_nonempty_str(entry.get("integrity")),
                    dev=entry.get("dev") is True,
                    optional=entry.get("optional") is True,
                    peer=entry.get("peer") is True,
                    requires_build=_bool_true(entry, "hasInstallScript", "requiresBuild"),
                    deps=dep_names,
                ),
            )
        return Lockfile("npm", format_version, packages)

    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        if version in (2, 3):
            raise LockfileError("npm lockfile has neither packages nor dependencies maps")
        raise LockfileError("npm v1 lockfile is missing the dependencies map")

    def walk(dep_map: dict[str, Any]) -> None:
        for name, entry in sorted(dep_map.items()):
            if not isinstance(entry, dict):
                raise LockfileError(f"npm dependency {name!r} must be a JSON object")
            version_value = _nonempty_str(entry.get("version"))
            if version_value is None:
                continue
            nested = entry.get("dependencies")
            dep_names: tuple[str, ...] | None = None
            if isinstance(nested, dict):
                dep_names = tuple(sorted(str(dep_name) for dep_name in nested))
            add_record(
                packages,
                make_record(
                    str(name),
                    version_value,
                    source=_nonempty_str(entry.get("resolved")),
                    integrity=_nonempty_str(entry.get("integrity")),
                    dev=entry.get("dev") is True,
                    optional=entry.get("optional") is True,
                    requires_build=_bool_true(entry, "hasInstallScript", "requiresBuild"),
                    deps=dep_names,
                ),
            )
            if isinstance(nested, dict):
                walk(nested)

    walk(dependencies)
    return Lockfile("npm", format_version, packages)


# ---------------------------------------------------------------------------
# PEP 751 pylock.toml


def _collect_pylock_hashes(node: Any) -> list[str]:
    hashes: list[str] = []
    if not isinstance(node, dict):
        return hashes
    raw = node.get("hashes")
    if isinstance(raw, dict):
        for algorithm, digest in raw.items():
            if isinstance(algorithm, str) and isinstance(digest, str) and algorithm.strip() and digest.strip():
                hashes.append(f"{algorithm.strip().lower()}:{digest.strip()}")
    return hashes


def _pylock_vcs_source(package: dict[str, Any]) -> str | None:
    commit = None
    for key in ("commit-id", "commit_id", "commit", "commit-hash"):
        candidate = _nonempty_str(package.get(key))
        if candidate:
            commit = candidate
            break
    raw_vcs = package.get("vcs")
    if isinstance(raw_vcs, dict):
        for key in ("commit-id", "commit_id", "commit", "revision", "requested-revision"):
            candidate = _nonempty_str(raw_vcs.get(key))
            if candidate:
                commit = commit or candidate
                break
        base = _nonempty_str(raw_vcs.get("url")) or _nonempty_str(raw_vcs.get("repository"))
        vcs_type = _nonempty_str(raw_vcs.get("type")) or _nonempty_str(raw_vcs.get("vcs")) or "git"
        if base:
            source = f"vcs:{vcs_type}+{base}"
            if commit:
                source += f"#{commit}"
            return source
        if commit:
            return f"vcs:commit:{commit}"
        return None
    if isinstance(raw_vcs, str) and raw_vcs.strip():
        source = raw_vcs.strip()
        if not source.startswith("vcs:"):
            source = "vcs:" + source
        if commit and "#" not in source:
            source += f"#{commit}"
        return source
    if commit:
        return f"vcs:commit:{commit}"
    return None


def parse_pylock(text: str) -> Lockfile:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError(f"invalid TOML in pylock file: {exc}") from exc
    lock_version = data.get("lock-version")
    if not isinstance(lock_version, str) or not lock_version.strip():
        raise LockfileError("pylock file is missing lock-version")
    lock_version = lock_version.strip()
    if lock_version != "1.0":
        raise LockfileError(f"unsupported pylock lock-version {lock_version!r}")
    raw_packages = data.get("packages", [])
    if not isinstance(raw_packages, list):
        raise LockfileError("pylock packages must be an array of tables")
    packages: dict[str, dict[str, Any]] = {}
    for index, package in enumerate(raw_packages):
        if not isinstance(package, dict):
            raise LockfileError(f"pylock packages entry {index} must be a table")
        name = _nonempty_str(package.get("name"))
        if name is None:
            raise LockfileError(f"pylock packages entry {index} is missing name")
        version = _nonempty_str(package.get("version")) or "unversioned"
        hashes: list[str] = []
        urls: list[str] = []
        sdist = package.get("sdist")
        if isinstance(sdist, dict):
            hashes.extend(_collect_pylock_hashes(sdist))
            sdist_url = _nonempty_str(sdist.get("url")) or _nonempty_str(sdist.get("path"))
            if sdist_url:
                urls.append(sdist_url)
        wheels = package.get("wheels")
        if isinstance(wheels, list):
            for wheel in wheels:
                if not isinstance(wheel, dict):
                    continue
                hashes.extend(_collect_pylock_hashes(wheel))
                wheel_url = _nonempty_str(wheel.get("url")) or _nonempty_str(wheel.get("path"))
                if wheel_url and not urls:
                    urls.append(wheel_url)
        source = urls[0] if urls else _pylock_vcs_source(package)
        integrity = ";".join(sorted(set(hashes))) if hashes else None
        marker = _nonempty_str(package.get("marker"))
        add_record(
            packages,
            make_record(
                name,
                version,
                source=source,
                integrity=integrity,
                marker=marker,
                optional=package.get("optional") is True,
            ),
        )
    return Lockfile("pylock", lock_version, packages)


# ---------------------------------------------------------------------------
# Cargo.lock


def parse_cargo(text: str) -> Lockfile:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError(f"invalid TOML in Cargo.lock: {exc}") from exc
    version = data.get("version")
    if version is None:
        format_version = "unknown"
    elif isinstance(version, (int, str)) and not isinstance(version, bool):
        format_version = str(version)
    else:
        raise LockfileError("Cargo.lock version must be an integer or string")
    raw_packages = data.get("package", [])
    if not isinstance(raw_packages, list):
        raise LockfileError("Cargo.lock package must be an array of tables")
    packages: dict[str, dict[str, Any]] = {}
    for index, package in enumerate(raw_packages):
        if not isinstance(package, dict):
            raise LockfileError(f"Cargo.lock package entry {index} must be a table")
        name = _nonempty_str(package.get("name"))
        version_value = _nonempty_str(package.get("version"))
        if name is None or version_value is None:
            raise LockfileError(f"Cargo.lock package entry {index} is missing name or version")
        checksum = _nonempty_str(package.get("checksum"))
        integrity = f"sha256:{checksum.lower()}" if checksum else None
        raw_deps = package.get("dependencies")
        dep_names = None
        if isinstance(raw_deps, list):
            dep_names = tuple(sorted(str(item) for item in raw_deps if isinstance(item, str)))
        add_record(
            packages,
            make_record(
                name,
                version_value,
                source=_nonempty_str(package.get("source")),
                integrity=integrity,
                deps=dep_names,
            ),
        )
    return Lockfile("cargo", format_version, packages)


# ---------------------------------------------------------------------------
# go.sum


def parse_go(text: str) -> Lockfile:
    hashes: dict[tuple[str, str], set[str]] = {}
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 3:
            raise LockfileError(f"go.sum line {line_number}: expected 3 fields, got {len(fields)}")
        module, raw_version, digest = fields
        if not module or not GO_VERSION_RE.match(raw_version):
            raise LockfileError(f"go.sum line {line_number}: invalid module or version")
        if not GO_HASH_RE.match(digest):
            raise LockfileError(f"go.sum line {line_number}: invalid h1 hash")
        version = raw_version[:-7] if raw_version.endswith("/go.mod") else raw_version
        if not version:
            raise LockfileError(f"go.sum line {line_number}: empty version")
        hashes.setdefault((module, version), set()).add(digest)
    packages: dict[str, dict[str, Any]] = {}
    for (module, version), digests in sorted(hashes.items()):
        add_record(
            packages,
            make_record(
                module,
                version,
                integrity=";".join(sorted(digests)),
            ),
        )
    return Lockfile("go", "go.sum", packages)


# ---------------------------------------------------------------------------
# pnpm-lock.yaml (YAML subset)


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote is not None:
            if char == quote:
                if quote == "'" and index + 1 < len(line) and line[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            elif char == "\\" and quote == '"':
                index += 2
                continue
        else:
            if char in ("'", '"'):
                quote = char
            elif char == "#" and (index == 0 or line[index - 1].isspace()):
                return line[:index].rstrip()
        index += 1
    return line.rstrip()


def _unquote_yaml(value: str) -> Any:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == text[-1] == '"':
        inner = text[1:-1]
        try:
            return json.loads('"' + inner + '"')
        except json.JSONDecodeError:
            return inner
    if text in ("null", "~"):
        return None
    if text == "true":
        return True
    if text == "false":
        return False
    return text


def _split_yaml_key_value(content: str) -> tuple[str, str] | None:
    quote: str | None = None
    index = 0
    while index < len(content):
        char = content[index]
        if quote is not None:
            if char == quote:
                if quote == "'" and index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            elif char == "\\" and quote == '"':
                index += 2
                continue
        else:
            if char in ("'", '"'):
                quote = char
            elif char == ":":
                key = content[:index].strip()
                value = content[index + 1:].strip()
                key_value = _unquote_yaml(key)
                if not isinstance(key_value, str) or not key_value:
                    return None
                return key_value, value
        index += 1
    return None


def _split_inline_parts(inner: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(inner):
        char = inner[index]
        if quote is not None:
            current.append(char)
            if char == quote:
                if quote == "'" and index + 1 < len(inner) and inner[index + 1] == "'":
                    current.append(inner[index + 1])
                    index += 2
                    continue
                quote = None
            elif char == "\\" and quote == '"' and index + 1 < len(inner):
                current.append(inner[index + 1])
                index += 2
                continue
        else:
            if char in ("'", '"'):
                quote = char
                current.append(char)
            elif char in "[{":
                depth += 1
                current.append(char)
            elif char in "]}":
                depth -= 1
                current.append(char)
            elif char == "," and depth == 0:
                parts.append("".join(current))
                current = []
            else:
                current.append(char)
        index += 1
    if current:
        parts.append("".join(current))
    return parts


def _parse_inline_map(value: str) -> dict[str, Any] | None:
    text = value.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return None
    inner = text[1:-1].strip()
    result: dict[str, Any] = {}
    if not inner:
        return result
    for part in _split_inline_parts(inner):
        if not part.strip():
            continue
        pair = _split_yaml_key_value(part)
        if pair is None:
            continue
        key, raw_value = pair
        if raw_value.startswith("{") and raw_value.endswith("}"):
            nested = _parse_inline_map(raw_value)
            result[key] = nested if nested is not None else raw_value
        else:
            result[key] = _unquote_yaml(raw_value)
    return result


def normalize_pnpm_key(key: str) -> tuple[str, str] | None:
    text = key.strip()
    while True:
        stripped = re.sub(r"\([^()]*\)$", "", text)
        if stripped == text:
            break
        text = stripped
    text = text.lstrip("/")
    if not text:
        return None
    delimiter = text.find("@", 1)
    if delimiter != -1:
        name = text[:delimiter]
        tail = text[delimiter + 1:]
        version = tail.split("_", 1)[0]
        if name and version and "/" not in version:
            return name, version
    parts = text.split("/")
    if len(parts) >= 2:
        version = parts[-1].split("_", 1)[0]
        name = "/".join(parts[:-1])
        if name and version:
            return name, version
    return None


def _pnpm_source(resolution: dict[str, Any]) -> str | None:
    tarball = _nonempty_str(resolution.get("tarball"))
    repo = _nonempty_str(resolution.get("repo"))
    commit = _nonempty_str(resolution.get("commit"))
    kind = (_nonempty_str(resolution.get("type")) or "").lower()
    if repo and (commit or kind in ("git", "hg")):
        prefix = "hg+" if kind == "hg" else "git+"
        base = repo if repo.startswith(("git+", "hg+", "git://", "ssh://")) else prefix + repo
        return f"{base}#{commit}" if commit and "#" not in base else base
    if tarball:
        return tarball
    if repo:
        return repo if repo.startswith(("git+", "git://", "ssh://")) else "git+" + repo
    if commit:
        return f"vcs:commit:{commit}"
    return None


def _pnpm_entry(key: str, nested: list[tuple[int, str, int]], inline: dict[str, Any] | None) -> dict[str, Any] | None:
    parsed_key = normalize_pnpm_key(key)
    if parsed_key is None:
        return None
    name, version = parsed_key
    resolution: dict[str, Any] = {}
    flags: dict[str, bool] = {}
    if isinstance(inline, dict):
        if isinstance(inline.get("resolution"), dict):
            resolution.update(inline["resolution"])
        for flag in ("dev", "optional", "requiresBuild", "hasBin"):
            if flag in inline:
                flags[flag] = inline[flag] is True or str(inline[flag]).lower() == "true"
    index = 0
    while index < len(nested):
        indent, content, _line = nested[index]
        if content.startswith("- "):
            index += 1
            continue
        pair = _split_yaml_key_value(content)
        if pair is None:
            index += 1
            continue
        field, raw_value = pair
        if field == "resolution":
            if raw_value.startswith("{"):
                inline_resolution = _parse_inline_map(raw_value)
                if inline_resolution:
                    resolution.update(inline_resolution)
                index += 1
                continue
            if raw_value in ("", "null", "~"):
                child_index = index + 1
                while child_index < len(nested) and nested[child_index][0] > indent:
                    child_pair = _split_yaml_key_value(nested[child_index][1])
                    if child_pair is not None and child_pair[1] not in ("", "null", "~"):
                        child_key, child_value = child_pair
                        resolution[child_key] = _unquote_yaml(child_value)
                    child_index += 1
                index = child_index
                continue
        if field in ("dev", "optional", "requiresBuild", "hasBin"):
            flags[field] = raw_value.strip().lower() == "true"
        index += 1
    integrity = _nonempty_str(resolution.get("integrity"))
    return make_record(
        name,
        version,
        source=_pnpm_source(resolution),
        integrity=integrity,
        dev=flags.get("dev", False),
        optional=flags.get("optional", False),
        requires_build=flags.get("requiresBuild", False),
    )


def parse_pnpm(text: str) -> Lockfile:
    lines: list[tuple[int, str, int]] = []
    seen_content = False
    for line_number, raw in enumerate(text.splitlines(), 1):
        leading = raw[: len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in leading:
            raise LockfileError(f"pnpm lockfile line {line_number}: tabs are not valid indentation")
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        stripped = cleaned.strip()
        if stripped == "---":
            if seen_content:
                break
            continue
        if stripped == "...":
            break
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, stripped, line_number))
        seen_content = True
    if not lines:
        raise LockfileError("pnpm lockfile is empty")

    format_version: str | None = None
    packages: dict[str, dict[str, Any]] = {}
    index = 0
    while index < len(lines):
        indent, content, _line = lines[index]
        if indent != 0:
            index += 1
            continue
        pair = _split_yaml_key_value(content)
        if pair is None:
            index += 1
            continue
        key, raw_value = pair
        if key == "lockfileVersion":
            value = _unquote_yaml(raw_value)
            if (
                value is None
                or isinstance(value, (dict, list))
                or raw_value.startswith(("[", "{"))
            ):
                raise LockfileError("pnpm lockfile has an invalid lockfileVersion")
            format_version = str(value)
            index += 1
            continue
        if key != "packages":
            index += 1
            continue
        if raw_value in ("{}", "null", "~"):
            index += 1
            continue
        if raw_value != "":
            raise LockfileError("pnpm packages must be a block mapping")
        block_start = index + 1
        block_end = block_start
        while block_end < len(lines) and lines[block_end][0] > 0:
            block_end += 1
        block = lines[block_start:block_end]
        if block:
            entry_indent = block[0][0]
            entries: list[tuple[str, int, list[tuple[int, str, int]], dict[str, Any] | None]] = []
            current_key: str | None = None
            current_line = 0
            current_nested: list[tuple[int, str, int]] = []
            current_inline: dict[str, Any] | None = None
            for item_indent, item_content, item_line in block:
                if item_indent < entry_indent:
                    raise LockfileError(
                        f"pnpm lockfile line {item_line}: inconsistent indentation in packages"
                    )
                if item_indent == entry_indent:
                    if current_key is not None:
                        entries.append((current_key, current_line, current_nested, current_inline))
                    item_pair = _split_yaml_key_value(item_content)
                    if item_pair is None:
                        raise LockfileError(f"pnpm lockfile line {item_line}: expected 'key: value'")
                    current_key, item_raw = item_pair
                    current_line = item_line
                    current_nested = []
                    current_inline = None
                    if item_raw not in ("", "{}", "null", "~"):
                        inline_map = _parse_inline_map(item_raw)
                        if inline_map is None:
                            raise LockfileError(
                                f"pnpm lockfile line {item_line}: unsupported inline package entry"
                            )
                        current_inline = inline_map
                else:
                    if current_key is None:
                        raise LockfileError(
                            f"pnpm lockfile line {item_line}: nested content before package key"
                        )
                    current_nested.append((item_indent, item_content, item_line))
            if current_key is not None:
                entries.append((current_key, current_line, current_nested, current_inline))
            for entry_key, _entry_line, entry_nested, entry_inline in entries:
                record = _pnpm_entry(entry_key, entry_nested, entry_inline)
                if record is not None:
                    add_record(packages, record)
        index = block_end
    if format_version is None:
        raise LockfileError("pnpm lockfile is missing lockfileVersion")
    return Lockfile("pnpm", format_version, packages)


# ---------------------------------------------------------------------------
# Detection and dispatch


def detect_ecosystem(path: str | None, text: str) -> str:
    name = Path(path).name.lower() if path else ""
    if name in ("pnpm-lock.yaml", "pnpm-lock.yml"):
        return "pnpm"
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm"
    if name == "cargo.lock":
        return "cargo"
    if name == "go.sum":
        return "go"
    if (name.startswith("pylock") and name.endswith(".toml")) or name.endswith(".pylock.toml"):
        return "pylock"

    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and "lockfileVersion" in data:
            return "npm"
    if "[[package]]" in text:
        return "cargo"
    if re.search(r"(?m)^\s*lock-version\s*=", text):
        return "pylock"
    if re.search(r"(?m)^lockfileVersion\s*:", text) and re.search(
        r"(?m)^(?:packages|importers|settings)\s*:", text
    ):
        return "pnpm"
    go_lines = [line.strip() for line in text.splitlines() if line.strip()]
    if go_lines and all(len(line.split()) == 3 and GO_HASH_RE.match(line.split()[2]) for line in go_lines[:5]):
        return "go"
    raise LockfileError("could not detect lockfile ecosystem; pass --ecosystem explicitly")


def parse_lockfile(text: str, ecosystem: str) -> Lockfile:
    parser = {
        "npm": parse_npm,
        "pnpm": parse_pnpm,
        "pylock": parse_pylock,
        "cargo": parse_cargo,
        "go": parse_go,
    }.get(ecosystem)
    if parser is None:
        raise LockfileError(f"unsupported ecosystem {ecosystem!r}; choose one of {', '.join(ECOSYSTEMS)}")
    return parser(text)
