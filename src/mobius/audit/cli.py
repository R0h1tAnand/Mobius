"""`mobius scan` and `mobius compare`."""

import json
import zipfile
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer

from mobius.audit.compare import compare
from mobius.audit.models import Finding
from mobius.audit.sarif import to_sarif
from mobius.audit.scan import AppScan, scan_app
from mobius.core.terminal import echo


class Level(StrEnum):
    high = "high"
    medium = "medium"
    low = "low"


Target = Annotated[Path, typer.Argument(exists=True, help="APK, XAPK, APKS, IPA or split folder.")]
AsJson = Annotated[bool, typer.Option("--json", help="Print the full report.")]
Reveal = Annotated[bool, typer.Option(help="Print secrets in full.")]


def _scan(target: Path, reveal: bool) -> AppScan:
    try:
        return scan_app(target, reveal)
    except (zipfile.BadZipFile, ValueError) as error:
        echo(f"error: {error}")
        raise typer.Exit(2) from error


def _show(findings: list[Finding]) -> None:
    for f in findings:
        echo(f"{f.severity:<6} {f.title}  [{f.location}]")
        echo(f"       {f.detail}")


def scan_command(
    target: Target,
    as_json: AsJson = False,
    reveal: Reveal = False,
    sarif: Annotated[Path | None, typer.Option(help="Also write SARIF to this file.")] = None,
    fail_on: Annotated[
        Level | None, typer.Option(help="Exit 1 if a finding is at least this severe.")
    ] = None,
) -> None:
    """Run every static check on an app: settings, secrets and reachable code."""
    result = _scan(target, reveal)
    if sarif:
        sarif.write_text(json.dumps(to_sarif(result, version("mobius")), indent=2))
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        echo(f"{result.name} [{result.package or 'unknown package'}]")
        _show(result.findings)
        echo(f"{len(result.findings)} findings, {len(result.urls)} URLs (--json lists them)")
        for message in result.errors:
            echo(f"error: {message}")
    if fail_on:
        levels = list(Level)
        worst = levels[: levels.index(fail_on) + 1]
        if any(f.severity in worst for f in result.findings):
            raise typer.Exit(1)


def compare_command(old: Target, new: Target, as_json: AsJson = False) -> None:
    """Show what a new version of an app added or removed."""
    result = compare(_scan(old, False), _scan(new, False))
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
        return
    for title, names in [
        ("newly exported", result.newly_exported),
        ("no longer exported", result.no_longer_exported),
        ("new URL", result.new_urls),
    ]:
        for name in names:
            echo(f"{title}: {name}")
    echo(f"-- {len(result.new_findings)} new findings")
    _show(result.new_findings)
    echo(f"-- {len(result.fixed_findings)} no longer present")
    _show(result.fixed_findings)
