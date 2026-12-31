"""Rule catalog for locklens."""

RULES = [
    {
        "id": "ecosystem-mismatch",
        "severity": "critical",
        "title": "Lockfiles use different ecosystems",
        "description": "Baseline and current lockfiles must belong to the same package ecosystem.",
    },
    {
        "id": "lockfile-format-changed",
        "severity": "low",
        "title": "Lockfile format version changed",
        "description": "The lockfile format version differs between baseline and current and should be reviewed.",
    },
    {
        "id": "major-upgrade",
        "severity": "medium",
        "title": "Major version upgrade",
        "description": "A package upgraded to a higher semantic major version, which can include breaking changes.",
    },
    {
        "id": "package-downgraded",
        "severity": "high",
        "title": "Package version downgraded",
        "description": "A package moved to a lower version, which can reintroduce known bugs or vulnerabilities.",
    },
    {
        "id": "zero-major-minor-change",
        "severity": "medium",
        "title": "0.x minor version changed",
        "description": "In semantic versioning, 0.x minor releases may contain breaking changes.",
    },
    {
        "id": "prerelease-introduced",
        "severity": "medium",
        "title": "Prerelease version introduced",
        "description": "An added or upgraded package now resolves to a prerelease version.",
    },
    {
        "id": "integrity-changed",
        "severity": "high",
        "title": "Integrity changed for the same version",
        "description": "A package with the same name and version has a different artifact hash; the artifact may have been replaced.",
    },
    {
        "id": "integrity-dropped",
        "severity": "high",
        "title": "Integrity removed for the same version",
        "description": "A package that had an artifact hash in the baseline has no integrity value in the current lockfile.",
    },
    {
        "id": "integrity-reused-across-versions",
        "severity": "high",
        "title": "Integrity reused across different versions",
        "description": "A version change keeps the exact same artifact hash, which is unusual and should be verified.",
    },
    {
        "id": "source-changed",
        "severity": "high",
        "title": "Source changed for the same version",
        "description": "A package with the same name and version now resolves from a different URL or source.",
    },
    {
        "id": "source-dropped",
        "severity": "medium",
        "title": "Source removed for the same version",
        "description": "A package that had a source or resolution URL in the baseline has none in the current lockfile.",
    },
    {
        "id": "insecure-source",
        "severity": "high",
        "title": "Insecure source URL",
        "description": "A changed or added package resolves over unencrypted HTTP or git://.",
    },
    {
        "id": "unpinned-vcs-source",
        "severity": "medium",
        "title": "Unpinned VCS source",
        "description": "A changed or added package resolves from a VCS URL without a full 40-hex commit hash.",
    },
    {
        "id": "weak-integrity",
        "severity": "medium",
        "title": "Weak integrity algorithm",
        "description": "A changed or added package uses MD5 or SHA-1 integrity without a stronger hash.",
    },
    {
        "id": "missing-integrity",
        "severity": "low",
        "title": "Added or changed package has no integrity",
        "description": "An added package or a package with a changed version carries no artifact integrity value.",
    },
    {
        "id": "install-script-added",
        "severity": "medium",
        "title": "Install script or build step introduced",
        "description": "A package gained hasInstallScript, requiresBuild, or another install-time build flag.",
    },
    {
        "id": "dev-dependency-promoted",
        "severity": "medium",
        "title": "Dev dependency promoted to production",
        "description": "A package that was dev-only in the baseline is no longer marked dev and now ships in production.",
    },
    {
        "id": "optional-dependency-required",
        "severity": "low",
        "title": "Optional dependency became required",
        "description": "A package marked optional in the baseline is no longer optional.",
    },
    {
        "id": "dependency-edges-changed",
        "severity": "low",
        "title": "Declared dependency names changed",
        "description": "A package exposes a different set of direct dependency names than in the baseline.",
    },
    {
        "id": "version-fanout-increased",
        "severity": "low",
        "title": "More distinct versions of a package",
        "description": "The lockfile now contains more distinct versions for a package name than the baseline.",
    },
    {
        "id": "non-semver-version",
        "severity": "low",
        "title": "Version is not valid semantic versioning",
        "description": "An added or changed npm, pnpm or Cargo package has a version that cannot be parsed as SemVer.",
    },
]

RULES_BY_ID = {rule["id"]: rule for rule in RULES}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
FAIL_ON_VALUES = ("critical", "high", "medium", "low", "none")
ECOSYSTEMS = ("npm", "pnpm", "pylock", "cargo", "go")
DEFINITIONS = (
    "npm package-lock v1-v3",
    "pnpm lockfile v5-v9 (YAML subset)",
    "PEP 751 pylock.toml 1.0",
    "Cargo.lock v3-v4",
    "Go go.sum",
)
