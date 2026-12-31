"""Command-line interface for locklens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import WATERMARK, __version__
from .config import ConfigError, load_config, write_default_config
from .diff import diff_lockfiles
from .parsers import LockfileError, detect_ecosystem, parse_lockfile
from .report import build_report, render_json, render_sarif, render_text, should_fail
from .rules import DEFINITIONS, ECOSYSTEMS, FAIL_ON_VALUES, RULES

MAX_FILE_BYTES = 5 * 1024 * 1024


def _configure_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass


class ScanError(ValueError):
    """Raised when an input lockfile cannot be read."""


def _display_path(raw: str) -> str:
    return str(raw).replace("\\", "/")


def _read_file(raw: str) -> str:
    path = Path(raw)
    if not path.exists():
        raise ScanError(f"path not found: {raw}")
    if path.is_dir():
        raise ScanError(f"expected a lockfile, got a directory: {raw}")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ScanError(f"cannot read {raw}: {exc}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ScanError(f"file is larger than {MAX_FILE_BYTES} bytes: {raw}")
    if b"\x00" in data[:8192]:
        raise ScanError(f"file looks binary: {raw}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScanError(f"file is not valid UTF-8: {raw}") from exc


def _config_base(baseline: str, current: str) -> Path | None:
    for raw in (current, baseline):
        candidate = Path(raw)
        if candidate.parent.exists():
            return candidate.parent
    return None


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config, _config_base(args.baseline, args.current))
        if args.fail_on:
            config.fail_on = args.fail_on
    except ConfigError as exc:
        print(f"locklens: error: {exc}", file=sys.stderr)
        return 2
    try:
        baseline_text = _read_file(args.baseline)
        current_text = _read_file(args.current)
        if args.ecosystem == "auto":
            baseline_eco = detect_ecosystem(args.baseline, baseline_text)
            current_eco = detect_ecosystem(args.current, current_text)
        else:
            baseline_eco = args.ecosystem
            current_eco = args.ecosystem
        baseline_lock = parse_lockfile(baseline_text, baseline_eco)
        current_lock = parse_lockfile(current_text, current_eco)
    except (LockfileError, ScanError) as exc:
        print(f"locklens: error: {exc}", file=sys.stderr)
        return 2

    baseline_path = _display_path(args.baseline)
    current_path = _display_path(args.current)
    result = diff_lockfiles(
        baseline_lock,
        current_lock,
        config,
        baseline_path=baseline_path,
        current_path=current_path,
    )
    report = build_report(
        result,
        baseline_info={
            "path": baseline_path,
            "ecosystem": baseline_lock.ecosystem,
            "format_version": baseline_lock.format_version,
            "packages": len(baseline_lock.packages),
        },
        current_info={
            "path": current_path,
            "ecosystem": current_lock.ecosystem,
            "format_version": current_lock.format_version,
            "packages": len(current_lock.packages),
        },
        config=config,
    )
    renderer = {"text": render_text, "json": render_json, "sarif": render_sarif}[args.format]
    output = renderer(report)
    if args.out:
        try:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"locklens: error: cannot write {args.out}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    return 1 if should_fail(report) else 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps(RULES, indent=2, ensure_ascii=False))
        return 0
    print(f"locklens {__version__} ({WATERMARK}) — {len(RULES)} rules")
    print("standards: " + " · ".join(DEFINITIONS))
    for rule in RULES:
        print(f"  {rule['severity'].ljust(8)} {rule['id']}: {rule['title']}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        path = write_default_config(Path(args.repo), force=args.force)
    except (ConfigError, OSError) as exc:
        print(f"locklens: error: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="locklens",
        description="Offline lockfile diff reviewer for npm, pnpm, pylock, Cargo and go.sum.",
    )
    parser.add_argument("--version", action="version", version=f"locklens {__version__} ({WATERMARK})")
    sub = parser.add_subparsers(dest="command")

    diff = sub.add_parser("diff", help="Compare a baseline lockfile with a current lockfile.")
    diff.add_argument("baseline", help="Baseline lockfile path.")
    diff.add_argument("current", help="Current lockfile path.")
    diff.add_argument(
        "--ecosystem",
        choices=("auto",) + ECOSYSTEMS,
        default="auto",
        help="Lockfile ecosystem (default: detect per file).",
    )
    diff.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    diff.add_argument("--out", help="Write the report to this file instead of stdout.")
    diff.add_argument("--fail-on", choices=FAIL_ON_VALUES, help="Lowest severity that exits 1.")
    diff.add_argument("--config", help="Path to .locklens.json.")
    diff.set_defaults(func=_cmd_diff)

    rules = sub.add_parser("rules", help="List all rules.")
    rules.add_argument("--json", action="store_true", help="Print the rule catalog as JSON.")
    rules.set_defaults(func=_cmd_rules)

    init = sub.add_parser("init", help="Write a default .locklens.json configuration.")
    init.add_argument("--repo", default=".", help="Directory for the configuration file.")
    init.add_argument("--force", action="store_true", help="Overwrite an existing configuration.")
    init.set_defaults(func=_cmd_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
