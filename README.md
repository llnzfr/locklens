# locklens

![locklens banner](assets/banner.svg)

[![CI](https://github.com/llnzfr/locklens/actions/workflows/ci.yml/badge.svg)](https://github.com/llnzfr/locklens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-blue.svg)](https://github.com/llnzfr/locklens/releases/tag/v1.0.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-213%20passing-brightgreen.svg)](tests)
[![Rules](https://img.shields.io/badge/rules-21-0D9488.svg)](src/locklens/rules.py)

**locklens** is an offline lockfile diff reviewer. It compares a baseline
lockfile with a current lockfile, pairs package changes, and applies 21
supply-chain rules to the delta. Reports are available as text, JSON or SARIF
2.1.0 with exit codes that fit CI.

Supported ecosystems: npm package-lock v1-v3, pnpm lockfile v5-v9 (YAML subset),
PEP 751 `pylock.toml` 1.0, Cargo.lock v3-v4 and Go `go.sum`.

No network calls, no telemetry, no third-party runtime dependencies. Python
3.11+ standard library only. Watermark: `llnzfr`.

## Why locklens

A lockfile diff is hard to review by hand. A single line can hide a downgrade,
a changed artifact hash, a new install script or a switch to plain HTTP. locklens
answers questions such as:

- Did a package change version, and was it an upgrade, a downgrade or a 0.x
  minor bump?
- Did the artifact hash or source URL change for the same version?
- Did an added or upgraded package arrive over `http://`, `git://` or an
  unpinned VCS reference?
- Did a package lose its integrity value or fall back to SHA-1 or MD5?
- Did a dev-only dependency become a production dependency?
- Did the lockfile format or the ecosystem change between the two files?

It is a static diff and review gate. It does not query registries, vulnerability
databases, signatures or build systems.

## Features

- **21 rules** across ecosystem consistency, version transitions, artifact
  integrity, sources, install hooks, dependency scope, graph changes and
  version fanout. Every finding has a rule ID, severity, package label, version
  transition, change type and stable 16-hex fingerprint.
- **Five parsers**: npm package-lock v1, v2 and v3; pnpm lockfile YAML subset;
  PEP 751 `pylock.toml` 1.0; Cargo.lock v3 and v4; Go `go.sum`. Ecosystem
  detection uses the file name and then the file content.
- **Version comparison**: SemVer precedence, PEP 440 ordering (epochs,
  prereleases, post releases, dev releases, local versions) and a natural
  fallback such as Go pseudo-versions.
- **Change matching**: exact versions are compared for metadata changes;
  remaining versions are paired when unambiguous, by major version when
  possible, otherwise reported as added and removed.
- **Three report formats**: human-readable text, structured JSON and SARIF
  2.1.0 for code scanning and CI annotations.
- **CI exit codes**: `0` clean or below threshold, `1` findings at or above
  `fail_on`, `2` usage, configuration, I/O or parse error.
- **Composite GitHub Action** in `action.yml`, plus a test and smoke-test CI
  workflow on Linux and Windows.

## Quick start

```bash
git clone https://github.com/llnzfr/locklens.git
cd locklens
python -m pip install -e .
locklens --version
locklens rules
locklens diff examples/package-lock.baseline.json examples/package-lock.json
```

The bundled example contains deliberate lockfile changes and exits with code
`1` under the default `fail_on: high` threshold. It reports 9 changes and
12 findings: 4 high, 6 medium and 2 low.

```text
locklens 1.0.0 (llnzfr)
standards: npm package-lock v1-v3 · pnpm lockfile v5-v9 (YAML subset) · PEP 751 pylock.toml 1.0 · Cargo.lock v3-v4 · Go go.sum
baseline: examples/package-lock.baseline.json (npm, format 3, 6 packages)
current: examples/package-lock.json (npm, format 3, 9 packages)
changes: 9 (3 added, 0 removed, 2 upgraded, 1 downgraded, 3 changed) · findings: 12 (0 critical, 4 high, 6 medium, 2 low)

CHANGES (9)
  ...

FINDINGS (12)
  [HIGH] insecure-source — gamma
           gamma@0.3.0 resolves from insecure source 'http://mirror.example/gamma-0.3.0.tgz'.
  ...
```

Useful commands:

```bash
# JSON report, still failing CI on high findings
locklens diff package-lock.baseline.json package-lock.json --format json --out locklens.json

# SARIF for GitHub code scanning or other SARIF viewers
locklens diff old.lock new.lock --format sarif --out locklens.sarif

# Never fail on findings (useful for baseline collection)
locklens diff old.lock new.lock --format text --fail-on none

# Force an ecosystem when file names or content are unusual
locklens diff old.lock new.lock --ecosystem cargo

# Write a default .locklens.json in the current directory
locklens init
```

## Supported lockfiles

| Ecosystem | Files and formats | Notes |
| --- | --- | --- |
| `npm` | `package-lock.json`, `npm-shrinkwrap.json`, v1-v3 | Reads the `packages` map for v2/v3 and the recursive `dependencies` map for v1. Skips root `""` and `link` entries. Uses `resolved`, `integrity`, `dev`, `optional`, `peer`, `hasInstallScript`/`requiresBuild` and declared dependency names. |
| `pnpm` | `pnpm-lock.yaml`, `pnpm-lock.yml`, v5-v9 YAML subset | Block and inline `packages` entries, peer-suffix keys, `resolution` fields (`integrity`, `tarball`, `repo`, `commit`, `type`), `dev`, `optional`, `requiresBuild`. Anchors, aliases and tags stop the YAML scan. |
| `pylock` | `pylock.toml`, `pylock.*.toml`, `*.pylock.toml`, lock version `1.0` | Reads `[[packages]]` with `name`, `version`, `marker`, `optional`, sdist/wheel URLs and hashes and `[packages.vcs]` metadata. |
| `cargo` | `Cargo.lock`, format v3-v4 | Reads `[[package]]` entries with `name`, `version`, `source`, `checksum` and declared dependencies. Local path packages have no checksum or source. |
| `go` | `go.sum` | Groups `module version hash` lines, strips `/go.mod` suffixes and merges the `h1:` hashes for each module version. |

Limitations of the parsers: `requirements.txt`, Poetry, uv, PDM native locks,
yarn, bun, Pipfile.lock and other formats are not supported; dependency edges
for pnpm, pylock, Cargo (version-qualified names) and go.sum are not modelled or
are best-effort only.

## Rule catalog

`locklens rules` prints the same catalog as text or JSON (`--json`).

| Rule | Severity | What it checks |
| --- | --- | --- |
| `ecosystem-mismatch` | critical | Baseline and current lockfiles belong to the same ecosystem. |
| `lockfile-format-changed` | low | Lockfile format version changed between baseline and current. |
| `major-upgrade` | medium | A SemVer package upgraded to a higher major version. |
| `package-downgraded` | high | A package moved to a lower version. |
| `zero-major-minor-change` | medium | A 0.x package changed its minor version. |
| `prerelease-introduced` | medium | An added or upgraded package now resolves to a prerelease. |
| `integrity-changed` | high | Same name and version, different artifact hash. |
| `integrity-dropped` | high | Same name and version, hash removed. |
| `integrity-reused-across-versions` | high | A version change keeps the exact same artifact hash. |
| `source-changed` | high | Same name and version, different source or URL. |
| `source-dropped` | medium | Same name and version, source removed. |
| `insecure-source` | high | Added or changed package resolves over HTTP or `git://`. |
| `unpinned-vcs-source` | medium | Added or changed VCS source without a full 40-hex commit. |
| `weak-integrity` | medium | Added or changed package uses MD5 or SHA-1 without a stronger hash. |
| `missing-integrity` | low | Added package or changed version carries no integrity value. |
| `install-script-added` | medium | Added or changed package gained an install or build flag. |
| `dev-dependency-promoted` | medium | A dev-only package is no longer marked dev. |
| `optional-dependency-required` | low | An optional package is no longer optional. |
| `dependency-edges-changed` | low | Declared dependency names changed for a package. |
| `version-fanout-increased` | low | The lockfile now has more distinct versions of a package. |
| `non-semver-version` | low | An added or changed npm, pnpm or Cargo version is not SemVer. |

Severity meaning: `critical` makes the comparison invalid, `high` signals a
possible artifact, source or version compromise, `medium` is a risky change
that needs review, and `low` is a hygiene or portability recommendation.

### Version ordering

- SemVer strings (for example `1.2.3`, `1.2.3-rc.1`) use SemVer precedence.
- PEP 440 strings (for example `1.0rc1`, `1!2.0`, `2.0.post1`, `1.0.dev3`,
  `1.0+local`) use PEP 440 ordering: `dev < a < b < rc < final < post`, with
  epochs dominating and trailing release zeros ignored.
- Everything else, including Go pseudo-versions, uses a natural token
  comparison, and the raw string breaks remaining ties.

## Configuration

locklens reads `.locklens.json` from the directory of the current lockfile (or
the baseline lockfile when the current directory is missing) unless
`--config PATH` is given.

```json
{
  "disable_rules": ["lockfile-format-changed"],
  "fail_on": "high"
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `disable_rules` | `[]` | Rule IDs to suppress. Unknown IDs are rejected. |
| `fail_on` | `"high"` | Lowest severity that exits `1`: `critical`, `high`, `medium`, `low` or `none`. |

`locklens init` writes the default file and refuses to overwrite it without
`--force`. Unknown keys, wrong types, invalid severities and unknown rule IDs
exit `2` with a message on stderr.

## Reports and exit codes

- `text` is a compact header, a `CHANGES` list and a `FINDINGS` list sorted by
  severity, package, rule, versions and message.
- `json` contains `tool`, `version`, `watermark`, `standards`, `fail_on`,
  `disabled_rules`, `baseline`, `current` (each with `path`, `ecosystem`,
  `format_version`, `packages`), `changes`, `findings`, `summary` (`added`,
  `removed`, `upgraded`, `downgraded`, `changed`, `unchanged`,
  `total_changes`, `findings`, `by_severity`) and `disclaimer`. Each finding
  has `rule`, `title`, `severity`, `message`, `path`, `ecosystem`, `package`,
  `change`, `version_before`, `version_after` and `fingerprint`.
- `sarif` emits SARIF 2.1.0 with all 21 rules, rule indexes, `error`/`warning`/
  `note` levels, physical locations and
  `partialFingerprints.locklensFingerprint`.

Fingerprints are the first 16 hex characters of
`SHA-256(rule|ecosystem|package|version_before|version_after|change)`. They are
stable for the same finding and are intended for baselining or deduplication.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings at or above `fail_on` (or `fail_on` is `none`). |
| `1` | At least one finding at or above `fail_on`. |
| `2` | Usage error, config error, missing path, unreadable file or parse error. |

Input handling: each input must be a regular UTF-8 file of at most 5 MiB and
must not look binary. Invalid JSON, TOML, YAML subset syntax or incompatible
lockfile versions are parse errors (exit `2`).

## GitHub Action

```yaml
name: Lockfile review
on: pull_request

permissions:
  contents: read

jobs:
  locklens:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Extract baseline lockfile
        run: git show "origin/${{ github.base_ref }}:package-lock.json" > package-lock.baseline.json
      - uses: llnzfr/locklens@v1.0.0
        with:
          baseline: package-lock.baseline.json
          current: package-lock.json
          format: sarif
          output: locklens.sarif
          fail-on: high
```

Inputs: `baseline` and `current` (required), `format` (`sarif`, `json` or
`text`; default `sarif`), `output` (default `locklens.sarif`) and `fail-on`
(default `high`). The action installs the composite action's own source with
pip and runs `locklens diff`. For text output, the report is appended to the
job summary. To upload SARIF to GitHub code scanning, add
`github/codeql-action/upload-sarif` with the needed permissions in your
workflow.

## Research notes

Research for v1.0.0 was done on **2026-12-31** (UTC) from primary sources:

| Source | URL | Used for |
| --- | --- | --- |
| npm package-lock.json documentation | <https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json> | Lockfile versions 1-3, `packages` map, `resolved`, `integrity`, `dev`, `optional`, `devOptional`, `hasInstallScript`, `link` semantics. |
| pnpm lockfile documentation | <https://pnpm.io/lockfile> | YAML lockfile layout, lockfile versions, package keys, `resolution` fields and peer suffixes. |
| PEP 751: pylock.toml | <https://peps.python.org/pep-0751/> | `lock-version = "1.0"`, `[[packages]]`, `name`, `version`, `marker`, sdist/wheels, hashes, VCS commit IDs and the security rationale for hashes and sources. |
| Cargo: Cargo.toml vs Cargo.lock | <https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html> | Cargo.lock purpose, versioned format and package/checksum/source fields. |
| Go Modules Reference | <https://go.dev/ref/mod> | `go.sum` line format, `h1:` hashes and `/go.mod` suffix entries. |

Design choices derived from the research: compare explicit artifact hashes and
sources for the same version because lockfile tampering is the highest-signal
change; treat VCS references as safe only with a full 40-hex commit; keep
non-SemVer versions as a low finding instead of a parse error because Python,
pnpm and Go use other version schemes; flag ecosystem mismatch as critical and
stop the diff; and stay offline and deterministic so reports can run on every
pull request.

## Limitations

- Only the five lockfile formats listed above are supported. YAML support for
  pnpm is a subset, not a full YAML parser.
- Workspace and importer sections of pnpm lockfiles, `[tool]` tables, markers
  semantics and install metadata are not modelled beyond the fields listed.
- Dependency edges for pnpm are unknown, Cargo edge names may include version
  qualifiers, and go.sum has no graph; `dependency-edges-changed` fires only
  when both sides recorded dependency names.
- Version matching pairs single remaining versions across majors and otherwise
  pairs by SemVer major. Ambiguous multi-version changes are reported as added
  and removed instead of guessed.
- Go versions use natural comparison, not full Go semantic version ordering.
- No vulnerability lookup, signature verification, hash recomputation against
  real artifacts, registry metadata or network access.
- Lockfiles over 5 MiB are rejected. Reports echo untrusted strings (package
  names, URLs, paths); sanitize them before rendering in HTML.
- Policy decisions are yours: locklens is not legal, compliance or security
  certification.

## Roadmap

- v1.1: baseline suppression file keyed by fingerprint for accepted findings.
- v1.1: optional ecosystem adapters for Poetry, uv and requirements hashes.
- v1.2: multi-file diff groups (npm + pylock + go.sum) in one report and a
  configurable severity override table.
- v1.2: richer Cargo and pnpm dependency graph modelling.
- Later: ignore globs for paths/packages and a GitHub App style summary mode.

## Contributing

Issues and pull requests are welcome. Keep changes focused, add or update
tests under `tests/`, and run:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Use plain commit messages, keep the tool offline and dependency-free, and do
not add telemetry. Do not break the JSON report keys, SARIF shape, rule IDs or
fingerprint formula without a major version.

## Security

locklens treats lockfiles as untrusted data. It parses JSON, TOML and a bounded
YAML subset, never evaluates expressions, imports code, opens URLs or runs
subprocesses. Inputs over 5 MiB and binary inputs are rejected. Reports can
echo untrusted strings (package names, sources, paths) into text, JSON and
SARIF; sanitize or escape them before rendering in HTML.

To report a security issue, open a private GitHub security advisory on the
repository instead of a public issue.

## Support

If locklens saves you time, you can support development:

- Website: [7owy.fun](https://7owy.fun)
- BTC: `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj`
- ETH: `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe`
- SOL: `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy`

## License

MIT © 2026 llnzfr. See [LICENSE](LICENSE). Watermark: `llnzfr`.
