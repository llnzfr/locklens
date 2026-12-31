"""Configuration loading and validation for locklens."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rules import FAIL_ON_VALUES, RULES_BY_ID


class ConfigError(ValueError):
    """Raised when a configuration file is missing or invalid."""


@dataclass
class Config:
    disable_rules: list[str] = field(default_factory=list)
    fail_on: str = "high"


def validate_config_data(data: Any) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("configuration must be a JSON object")
    unknown = sorted(set(data) - {"disable_rules", "fail_on"})
    if unknown:
        raise ConfigError(f"unknown configuration key(s): {', '.join(unknown)}")
    disable = data.get("disable_rules", [])
    if not isinstance(disable, list) or not all(isinstance(x, str) for x in disable):
        raise ConfigError("disable_rules must be a list of rule ids")
    unknown_rules = sorted(set(disable) - set(RULES_BY_ID))
    if unknown_rules:
        raise ConfigError(f"unknown rule id(s): {', '.join(unknown_rules)}")
    fail_on = data.get("fail_on", "high")
    if not isinstance(fail_on, str) or fail_on not in FAIL_ON_VALUES:
        raise ConfigError("fail_on must be one of " + ", ".join(FAIL_ON_VALUES))
    return Config(disable_rules=sorted(set(disable)), fail_on=fail_on)


def load_config(explicit: str | None = None, base_dir: Path | None = None) -> Config:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"configuration file not found: {explicit}")
    else:
        search = base_dir if base_dir is not None else Path.cwd()
        path = search / ".locklens.json"
        if not path.is_file():
            return Config()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read configuration {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
    return validate_config_data(data)


def write_default_config(dest_dir: Path, *, force: bool = False) -> Path:
    path = dest_dir / ".locklens.json"
    if path.exists() and not force:
        raise ConfigError(f"configuration already exists: {path}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    payload = {"disable_rules": [], "fail_on": "high"}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path
