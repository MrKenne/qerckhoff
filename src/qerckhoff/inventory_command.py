"""The `inventory` command: list the cryptography a folder uses."""

from pathlib import Path

from qerckhoff.commands import EXIT_CLEAN, EXIT_ERROR, ScanResult, load_settings
from qerckhoff.config import ConfigError
from qerckhoff.discovery import find_scripts
from qerckhoff.inventory import Use, build_inventory, inventory_text
from qerckhoff.reporters.inventory_report import (
    format_inventory_json,
    format_inventory_text,
)

INVENTORY_FORMATS = ("text", "json")


def run_inventory(
    target: str,
    output_format: str = "text",
    config_path: str | None = None,
    use_config: bool = True,
) -> ScanResult:
    """Inventory a file or a folder. Only `exclude` from the config applies."""
    root = Path(target)
    if not root.exists():
        return ScanResult("", (f"error: {target} does not exist",), EXIT_ERROR)
    try:
        config, used = load_settings(root, config_path, use_config)
    except ConfigError as exc:
        return ScanResult("", (f"error: {exc}",), EXIT_ERROR)
    notes = (f"note: using {used.as_posix()}",) if used else ()

    files = [root] if root.is_file() else find_scripts(root, config.exclude)
    if not files and output_format == "text":
        return ScanResult("No scripts found.", (), EXIT_CLEAN, notes)

    uses: list[Use] = []
    errors: list[str] = []
    for file in files:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"error: cannot read {file}: {exc}")
            continue
        uses.extend(inventory_text(file.as_posix(), text))

    inventory = build_inventory(uses, len(files) - len(errors))
    if output_format == "json":
        report = format_inventory_json(inventory)
    else:
        report = format_inventory_text(inventory)
    exit_code = EXIT_ERROR if errors else EXIT_CLEAN
    return ScanResult(report, tuple(errors), exit_code, notes)
