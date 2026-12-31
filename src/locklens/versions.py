"""Version comparison and supply-chain helper predicates."""

from __future__ import annotations

import re
from functools import lru_cache

SEMVER_RE = re.compile(
    r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
PRERELEASE_RE = re.compile(
    r"(?i)(?:\d(?:a|b|rc)\d+|[._-](?:alpha|beta|preview|pre|dev|rc|a|b)[._-]?\d*(?:[._-]|$)|\d+\.dev\d+)"
)
PINNED_COMMIT_RE = re.compile(r"[#@:]([0-9a-fA-F]{40})(?:[&#/?]|$)")
WEAK_INTEGRITY_RE = re.compile(r"^(?:md5|sha1)[-:]", re.IGNORECASE)
STRONG_INTEGRITY_RE = re.compile(r"^(?:sha256|sha384|sha512|sha3|blake2|blake3)[-:]", re.IGNORECASE)
VCS_PREFIXES = ("git+", "git://", "git@", "ssh://", "hg+", "svn+", "bzr+", "vcs:")
PEP440_RE = re.compile(
    r"^[vV]?(?:(\d+)!)?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(a|b|rc|alpha|beta|c|pre|preview)[-_.]?(\d*))?"
    r"(?:[-_.]?(post|rev|r)[-_.]?(\d*))?"
    r"(?:[-_.]?(dev)[-_.]?(\d*))?"
    r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$",
    re.IGNORECASE,
)
PEP440_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2, "c": 2, "pre": 2, "preview": 2}


def _pep440_local(local: str | None) -> tuple[tuple[int, int | str], ...]:
    if not local:
        return ()
    return tuple(
        (0, int(segment)) if segment.isdigit() else (1, segment.casefold())
        for segment in re.split(r"[-_.]", local)
        if segment
    )


def parse_pep440(version: object) -> tuple[object, ...] | None:
    """Return a PEP 440 sort key, or None when the string is not PEP 440."""
    if not isinstance(version, str):
        return None
    match = PEP440_RE.match(version.strip())
    if not match:
        return None
    epoch = int(match.group(1) or 0)
    release = [int(part) for part in match.group(2).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre_label, pre_number, post_label, post_number, dev_label, dev_number = match.group(3, 4, 5, 6, 7, 8)
    if pre_label is not None:
        pre_key = (PEP440_PRE_RANK[pre_label.lower()], int(pre_number or 0))
    elif post_label is None and dev_label is not None:
        pre_key = (-1, 0)
    else:
        pre_key = (3, 0)
    post_key = (0, 0) if post_label is None else (1, int(post_number or 0))
    dev_key = (1, 0) if dev_label is None else (0, int(dev_number or 0))
    return (
        epoch,
        tuple(release),
        pre_key,
        post_key,
        dev_key,
        _pep440_local(match.group(9)),
    )


def parse_semver(version: object) -> tuple[int, int, int, str | None] | None:
    if not isinstance(version, str):
        return None
    match = SEMVER_RE.match(version.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), match.group(4)


def _compare_prerelease(left: str | None, right: str | None) -> int:
    if left is None and right is None:
        return 0
    if left is None:
        return 1
    if right is None:
        return -1
    left_parts = left.split(".")
    right_parts = right.split(".")
    for a, b in zip(left_parts, right_parts):
        if a == b:
            continue
        a_num = a.isdigit()
        b_num = b.isdigit()
        if a_num and b_num:
            if int(a) != int(b):
                return -1 if int(a) < int(b) else 1
            continue
        if a_num != b_num:
            return -1 if a_num else 1
        return -1 if a < b else 1
    if len(left_parts) == len(right_parts):
        return 0
    return -1 if len(left_parts) < len(right_parts) else 1


def compare_semver(left: object, right: object) -> int | None:
    a = parse_semver(left)
    b = parse_semver(right)
    if a is None or b is None:
        return None
    for x, y in zip(a[:3], b[:3]):
        if x != y:
            return -1 if x < y else 1
    return _compare_prerelease(a[3], b[3])


def _natural_tokens(version: str) -> list[tuple[int, int | str]]:
    pieces = re.findall(r"\d+|[A-Za-z]+|[^A-Za-z0-9]+", version)
    tokens: list[tuple[int, int | str]] = []
    for piece in pieces:
        if piece.isdigit():
            tokens.append((0, int(piece)))
        else:
            tokens.append((1, piece.casefold()))
    return tokens


def compare_versions(left: object, right: object) -> int:
    """Compare two version strings. Return -1, 0 or 1."""
    if not isinstance(left, str) or not isinstance(right, str):
        return 0
    semver_result = compare_semver(left, right)
    if semver_result is not None:
        return semver_result
    left_pep440 = parse_pep440(left)
    right_pep440 = parse_pep440(right)
    if left_pep440 is not None and right_pep440 is not None:
        if left_pep440 == right_pep440:
            return 0
        return -1 if left_pep440 < right_pep440 else 1
    left_tokens = _natural_tokens(left)
    right_tokens = _natural_tokens(right)
    for a, b in zip(left_tokens, right_tokens):
        if a == b:
            continue
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        return -1 if a[1] < b[1] else 1
    if len(left_tokens) != len(right_tokens):
        return -1 if len(left_tokens) < len(right_tokens) else 1
    if left == right:
        return 0
    return -1 if left < right else 1


def is_prerelease(version: object) -> bool:
    if not isinstance(version, str):
        return False
    parsed = parse_semver(version)
    if parsed is not None:
        return parsed[3] is not None
    return PRERELEASE_RE.search(version) is not None


def is_vcs_source(source: object) -> bool:
    if not isinstance(source, str):
        return False
    text = source.strip().lower()
    if text.startswith(VCS_PREFIXES):
        return True
    return "github:" in text[:12] or text.startswith("bitbucket:") or text.startswith("gitlab:")


def is_pinned_vcs_source(source: object) -> bool:
    if not is_vcs_source(source):
        return False
    return PINNED_COMMIT_RE.search(str(source)) is not None


def integrity_is_weak(integrity: object) -> bool:
    if not isinstance(integrity, str) or not integrity.strip():
        return False
    tokens = [token for token in re.split(r"[;\s]+", integrity.strip()) if token]
    if not tokens:
        return False
    has_weak = any(WEAK_INTEGRITY_RE.match(token) for token in tokens)
    has_strong = any(STRONG_INTEGRITY_RE.match(token) for token in tokens)
    return has_weak and not has_strong


@lru_cache(maxsize=512)
def normalise_ecosystem(value: str) -> str:
    return value.strip().lower()
