"""Command line entry point."""

import json
import zipfile
from pathlib import Path
from typing import Annotated

import typer

from mobius.binary.apk import analyze_apk
from mobius.binary.models import NativeReport
from mobius.binary.native import UnsupportedBinary, analyze_native
from mobius.core.tools import check_tools
from mobius.ipc.models import SurfaceReport
from mobius.ipc.surface import analyze_surface

app = typer.Typer(no_args_is_help=True, help="Mobile OS vulnerability research workbench.")


@app.callback()
def root() -> None:
    pass


@app.command()
def doctor() -> None:
    """Show which external tools are available."""
    for status in check_tools():
        where = status.path or f"missing (needed for {status.tool.used_for})"
        typer.echo(f"{status.tool.name:<10} {where}")


@app.command()
def analyze(
    target: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    as_json: Annotated[bool, typer.Option("--json", help="Print the full report.")] = False,
) -> None:
    """Analyse an APK, ELF or Mach-O file."""
    try:
        if zipfile.is_zipfile(target):
            apk = analyze_apk(target)
            if as_json:
                typer.echo(apk.model_dump_json(indent=2))
                return
            for library in apk.native_libraries:
                _print_native(library)
            for method in apk.native_methods:
                where = ", ".join(method.libraries) or "no exported symbol"
                _echo(f"native {method.class_name}.{method.method}{method.descriptor} -> {where}")
            for error in apk.errors:
                _echo(f"error: {error}")
        else:
            reports = analyze_native(target.read_bytes(), target.name)
            if as_json:
                typer.echo(json.dumps([r.model_dump() for r in reports], indent=2))
                return
            for report in reports:
                _print_native(report)
    except (UnsupportedBinary, zipfile.BadZipFile) as error:
        _echo(f"error: {error}")
        raise typer.Exit(1) from error


@app.command()
def surface(
    target: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    as_json: Annotated[bool, typer.Option("--json", help="Print the full report.")] = False,
) -> None:
    """List an APK's exported components and Binder transaction handlers."""
    try:
        report = analyze_surface(target)
    except zipfile.BadZipFile as error:
        _echo(f"error: {error}")
        raise typer.Exit(1) from error
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _print_surface(report)


def _print_surface(report: SurfaceReport) -> None:
    _echo(f"{report.name} [{report.package or 'unknown package'}]")
    for component in report.exported:
        guards = ", ".join(
            f"{g.access}: {g.permission} ({g.level})" if g.permission else f"{g.access}: none"
            for g in component.guards
        )
        mark = "!" if any(g.open for g in component.guards) else " "
        state = "" if component.enabled else " (disabled)"
        _echo(f"{mark} {component.kind} {component.name}{state}  {guards}")
    for binder in report.binders:
        checks = binder.permission_checks + binder.identity_reads
        mark = " " if checks else "!"
        found = ", ".join(checks) or "no caller check found"
        _echo(f"{mark} binder {binder.name}  {found}")
        if binder.parcel_reads:
            _echo(f"    reads: {', '.join(binder.parcel_reads)}")
    for error in report.errors:
        _echo(f"error: {error}")


def _echo(line: str) -> None:
    # Names come from untrusted files: never send their control characters to the terminal.
    typer.echo("".join(c if c.isprintable() else repr(c)[1:-1] for c in line))


def _print_native(report: NativeReport) -> None:
    _echo(f"{report.name} [{report.format} {report.arch}]")
    enabled = report.mitigations.model_dump(exclude_none=True)
    _echo("  " + "  ".join(f"{key}={value}" for key, value in enabled.items()))
    _echo(f"  {len(report.imports)} imports, {len(report.exports)} exports")
    for risky in report.risky_imports:
        _echo(f"  ! {risky.symbol} ({risky.category})")


def main() -> None:
    app()
