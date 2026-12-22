"""Command line entry point."""

import json
import zipfile
from pathlib import Path
from typing import Annotated, Any

import frida
import typer

from mobius.audit.cli import compare_command, scan_command
from mobius.binary.models import NativeReport
from mobius.core.terminal import echo
from mobius.core.tools import check_tools
from mobius.fuzz.cli import app as fuzz_app
from mobius.instrument.device import DeviceError, start_frida_server
from mobius.instrument.hooks import TraceConfig, parse_java, parse_native
from mobius.instrument.trace import trace as run_trace
from mobius.intel.cli import DEFAULT_DB
from mobius.intel.cli import app as intel_app
from mobius.intel.store import Store
from mobius.ipc.models import SurfaceReport
from mobius.ipc.surface import analyze_surface

app = typer.Typer(no_args_is_help=True, help="Mobile OS vulnerability research workbench.")


app.command("scan")(scan_command)
app.command("compare")(compare_command)
app.add_typer(fuzz_app, name="fuzz")
app.add_typer(intel_app, name="intel")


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
    # Imported here: LIEF prints leak warnings at exit when loaded in a Frida session.
    from mobius.binary.apk import analyze_apk
    from mobius.binary.native import UnsupportedBinary, analyze_native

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
                echo(f"native {method.class_name}.{method.method}{method.descriptor} -> {where}")
            for error in apk.errors:
                echo(f"error: {error}")
        else:
            reports = analyze_native(target.read_bytes(), target.name)
            if as_json:
                typer.echo(json.dumps([r.model_dump() for r in reports], indent=2))
                return
            for report in reports:
                _print_native(report)
    except (UnsupportedBinary, zipfile.BadZipFile) as error:
        echo(f"error: {error}")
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
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _print_surface(report)


@app.command("frida-server")
def frida_server(
    server: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    serial: Annotated[str | None, typer.Option(help="adb device serial.")] = None,
) -> None:
    """Push frida-server to a rooted emulator and start it."""
    try:
        start_frida_server(server, serial)
    except DeviceError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error


@app.command()
def trace(
    package: str,
    java: Annotated[list[str] | None, typer.Option(help="Class or Class#method.")] = None,
    native: Annotated[list[str] | None, typer.Option(help="library.so!export.")] = None,
    permissions: Annotated[bool, typer.Option(help="Trace permission checks.")] = False,
    serial: Annotated[str | None, typer.Option(help="adb device serial.")] = None,
    duration: Annotated[float | None, typer.Option(help="Stop after this many seconds.")] = None,
) -> None:
    """Spawn an app and print traced calls as JSON lines."""
    try:
        config = TraceConfig(
            java=[parse_java(s) for s in java or []],
            native=[parse_native(s) for s in native or []],
            permissions=permissions,
        )
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error

    def show(event: dict[str, Any]) -> None:
        # json.dumps escapes control characters coming from the traced app.
        typer.echo(json.dumps(event))

    try:
        run_trace(package, config, show, serial, duration)
    except (
        FileNotFoundError,
        frida.InvalidArgumentError,
        frida.ExecutableNotFoundError,
        frida.ServerNotRunningError,
        frida.ProcessNotFoundError,
        frida.TransportError,
        frida.TimedOutError,
        frida.NotSupportedError,
    ) as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error


def _print_surface(report: SurfaceReport) -> None:
    echo(f"{report.name} [{report.package or 'unknown package'}]")
    for component in report.exported:
        guards = ", ".join(
            f"{g.access}: {g.permission} ({g.level})" if g.permission else f"{g.access}: none"
            for g in component.guards
        )
        mark = "!" if any(g.open for g in component.guards) else " "
        state = "" if component.enabled else " (disabled)"
        echo(f"{mark} {component.kind} {component.name}{state}  {guards}")
    for binder in report.binders:
        checks = binder.permission_checks + binder.identity_reads
        mark = " " if checks else "!"
        found = ", ".join(checks) or "no caller check found"
        echo(f"{mark} binder {binder.name}  {found}")
        if binder.parcel_reads:
            echo(f"    reads: {', '.join(binder.parcel_reads)}")
    for error in report.errors:
        echo(f"error: {error}")


@app.command()
def verify(
    target: Annotated[Path, typer.Argument(exists=True)],
    serial: Annotated[str | None, typer.Option(help="adb device serial.")] = None,
    wait: Annotated[float, typer.Option(help="Seconds to watch after starting.")] = 10.0,
    limit: Annotated[int, typer.Option(help="Most paths to try.")] = 10,
) -> None:
    """Run untapped paths on a test device and report which calls actually happen.

    The app must already be installed and frida-server running.
    """
    from mobius.instrument.verify import candidates, verify_path
    from mobius.reach.analyze import analyze_reach, package_name

    try:
        reach = analyze_reach(target)
        package = package_name(target)
        labels = {node.id: node.label for node in reach.nodes}
        paths = candidates(reach)[:limit]
        for path in paths:
            check = verify_path(package, path, labels[path.steps[-1].node], serial, wait)
            echo(f"{check.result:<12} {check.sink}  [{check.component}]")
            echo(f"             {check.command}")
            if check.detail:
                echo(f"             {check.detail}")
    except (zipfile.BadZipFile, FileNotFoundError, ValueError, frida.InvalidArgumentError) as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    except (frida.ServerNotRunningError, frida.ProcessNotFoundError, frida.TransportError) as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    echo(f"{len(paths)} paths tried. Tapped, guarded and bridge paths are not run.")


@app.command("diff")
def diff_command(
    old: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    new: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    as_json: Annotated[bool, typer.Option("--json", help="Print the full report.")] = False,
) -> None:
    """Show which functions differ between two builds of an ELF library."""
    from mobius.binary.diff import diff_libraries
    from mobius.binary.native import UnsupportedBinary

    try:
        result = diff_libraries(old, new)
    except UnsupportedBinary as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
        return
    for name in result.added:
        echo(f"added    {name}")
    for name in result.removed:
        echo(f"removed  {name}")
    for function in result.changed:
        echo(f"changed  {function.name}")
        for line in function.diff:
            echo(f"    {line}")
    echo(f"{result.unchanged} functions unchanged")


@app.command()
def report(
    triage_json: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    binary: Annotated[Path, typer.Option(exists=True, dir_okay=False, help="Fuzzed binary.")],
    output: Annotated[Path, typer.Option("--output", "-o")],
    cve: Annotated[list[str] | None, typer.Option(help="Related advisory to cite.")] = None,
    db: Annotated[Path, typer.Option(help="Advisory database.")] = DEFAULT_DB,
) -> None:
    """Write a Markdown report from `fuzz triage --json` output."""
    from mobius.fuzz.triage import TriageReport
    from mobius.report.render import render

    try:
        triage = TriageReport.model_validate_json(triage_json.read_bytes())
        advisories = []
        for identifier in cve or []:
            found = Store(db).search(cve=identifier)
            if not found:
                raise ValueError(f"{identifier} is not in {db}: run `mobius intel` first")
            advisories.extend(found)
        text = render(triage, binary, advisories)
    except ValueError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    output.write_text(text)
    echo(str(output))


@app.command()
def reach(
    target: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    as_json: Annotated[bool, typer.Option("--json", help="Print the full report.")] = False,
) -> None:
    """Trace paths from exported components to dangerous Java and native calls."""
    from mobius.reach.analyze import analyze_reach

    try:
        result = analyze_reach(target)
    except zipfile.BadZipFile as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
        return
    labels = {node.id: node.label for node in result.nodes}
    for path in result.paths:
        if path.source != "app":
            reachable = f"{path.source} bridge"
        else:
            reachable = "any app" if path.open else "guarded"
        if path.needs_tap:
            reachable += ", needs a tap"
        if path.fixed:
            reachable += ", fixed argument"
        echo(f"{path.severity:<6} {path.category} ({reachable})")
        echo("       " + " -> ".join(labels[step.node] for step in path.steps))
        for command in path.poc[:1] if path.open else []:
            echo(f"       try: {command}")
    echo(f"{len(result.paths)} paths found. No path does not mean unreachable.")
    for name in result.frameworks:
        echo(f"not traced: this app's logic is largely in {name}")
    for name in result.skipped_libraries:
        echo(f"not read: {name} has no ARM64 or x86_64 build")
    for message in result.errors:
        echo(f"error: {message}")


def _print_native(report: NativeReport) -> None:
    echo(f"{report.name} [{report.format} {report.arch}]")
    enabled = report.mitigations.model_dump(exclude_none=True)
    echo("  " + "  ".join(f"{key}={value}" for key, value in enabled.items()))
    echo(f"  {len(report.imports)} imports, {len(report.exports)} exports")
    for risky in report.risky_imports:
        echo(f"  ! {risky.symbol} ({risky.category})")


def main() -> None:
    app()
