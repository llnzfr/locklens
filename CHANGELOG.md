# Changelog

## 1.0.0 — 2026-12-31

First stable release.

- Added offline lockfile diff reviewer with 21 supply-chain rules for npm,
  pnpm, PEP 751 pylock, Cargo and go.sum.
- Added parsers for npm package-lock v1-v3, pnpm lockfile YAML subset,
  pylock.toml 1.0, Cargo.lock v3-v4 and Go go.sum.
- Added PEP 440 and SemVer version comparison with natural fallback for
  upgrades, downgrades, prereleases, epochs and local versions.
- Added rules for integrity changes and drops, reused hashes, source changes,
  insecure URLs, unpinned VCS sources, weak or missing integrity, install
  scripts, dev and optional promotions, dependency edge changes, version
  fanout, lockfile format and ecosystem changes.
- Added text, JSON and SARIF 2.1.0 reports with stable 16-hex fingerprints.
- Added `diff`, `rules` and `init` commands and exit codes 0/1/2.
- Added composite GitHub Action, CI workflow for Python 3.11-3.14 on Linux and
  Windows, bundled example lockfiles and 212 unit and CLI tests.
