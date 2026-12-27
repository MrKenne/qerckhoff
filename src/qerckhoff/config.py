"""Read the optional `.qerckhoff.toml` configuration file."""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from qerckhoff.discovery import is_excluded

CONFIG_NAME = ".qerckhoff.toml"
KNOWN_KEYS = {"exclude", "disable", "per-file-ignores"}
_RULE_ID = re.compile(r"QK\d{3}")


class ConfigError(Exception):
    """The configuration file cannot be read or is not valid."""


@dataclass(frozen=True)
class Config:
    exclude: tuple[str, ...] = ()
    disable: frozenset[str] = frozenset()
    per_file: tuple[tuple[str, frozenset[str]], ...] = ()

    def ignored_rules(self, relative: str) -> frozenset[str]:
        """Rule ids that must be dropped for the file at `relative`."""
        ignored = set(self.disable)
        for pattern, rule_ids in self.per_file:
            if is_excluded(relative, (pattern,)):
                ignored |= rule_ids
        return frozenset(ignored)


def find_config(root: Path) -> Path | None:
    """The config file inside a scanned folder, if there is one."""
    candidate = root / CONFIG_NAME
    if root.is_dir() and candidate.is_file():
        return candidate
    return None


def _string_list(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
        raise ConfigError(f"{where} must be a list of strings")
    return list(value)


def _rule_ids(value: object, where: str) -> frozenset[str]:
    ids: set[str] = set()
    for item in _string_list(value, where):
        rule_id = item.strip().upper()
        if not _RULE_ID.fullmatch(rule_id):
            raise ConfigError(f"{where}: {item!r} is not a rule id like QK001")
        ids.add(rule_id)
    return frozenset(ids)


def load_config(path: str | Path) -> Config:
    name = str(path)
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read {name}: {exc}") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{name} is not valid TOML: {exc}") from exc

    section = data.get("scan", {})
    if not isinstance(section, dict):
        raise ConfigError(f"{name}: [scan] must be a table")
    unknown = sorted(set(section) - KNOWN_KEYS)
    if unknown:
        names = ", ".join(unknown)
        raise ConfigError(f"{name}: unknown setting(s) in [scan]: {names}")

    raw = section.get("per-file-ignores", {})
    if not isinstance(raw, dict):
        raise ConfigError(f"{name}: per-file-ignores must be a table")
    per_file = tuple(
        (pattern, _rule_ids(ids, f"{name}: per-file-ignores[{pattern!r}]"))
        for pattern, ids in raw.items()
    )
    return Config(
        exclude=tuple(_string_list(section.get("exclude", []), f"{name}: exclude")),
        disable=_rule_ids(section.get("disable", []), f"{name}: disable"),
        per_file=per_file,
    )
