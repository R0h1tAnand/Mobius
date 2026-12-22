"""`mobius fuzz` commands."""

from pathlib import Path
from typing import Annotated

import typer

from mobius.core.terminal import echo
from mobius.fuzz.build import BuildError, Engine, build, symbolizer
from mobius.fuzz.target import DeviceTarget, HostTarget, Target, TargetError
from mobius.fuzz.triage import llvm_symbolize, triage

app = typer.Typer(no_args_is_help=True, help="Build, run and triage fuzzers.")

Binary = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]
Serial = Annotated[str | None, typer.Option(help="Run on this adb device.")]
Ndk = Annotated[Path | None, typer.Option(help="Android NDK directory.")]


def _target(binary: Path, serial: str | None) -> Target:
    return DeviceTarget(binary, serial) if serial else HostTarget(binary)


def _fail(error: Exception) -> typer.Exit:
    echo(f"error: {error}")
    return typer.Exit(1)


@app.command("build")
def build_harness(
    sources: Annotated[list[Path], typer.Argument(exists=True, dir_okay=False)],
    output: Annotated[Path, typer.Option("--output", "-o")],
    engine: Engine = Engine.LIBFUZZER,
    ndk: Ndk = None,
) -> None:
    """Compile a harness with ASan and UBSan. With --ndk, for x86_64 Android."""
    try:
        echo(str(build(sources, output, engine, ndk)))
    except BuildError as error:
        raise _fail(error) from error


@app.command("run")
def run_fuzzer(
    binary: Binary,
    corpus: Annotated[Path, typer.Option()],
    crashes: Annotated[Path, typer.Option()],
    seconds: Annotated[int, typer.Option(min=1)] = 60,
    serial: Serial = None,
) -> None:
    """Fuzz with a libFuzzer binary, continuing past crashes."""
    try:
        _target(binary, serial).fuzz(corpus.resolve(), crashes.resolve(), seconds)
    except TargetError as error:
        raise _fail(error) from error
    echo(f"{sum(p.is_file() for p in crashes.iterdir())} crashing inputs in {crashes}")


@app.command("triage")
def triage_crashes(
    binary: Binary,
    crashes: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    minimised: Annotated[Path | None, typer.Option(help="Write shrunk testcases here.")] = None,
    seconds: Annotated[int, typer.Option(min=1, help="Time limit per minimisation.")] = 30,
    serial: Serial = None,
    ndk: Ndk = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Group crashing inputs by error and stack."""
    try:
        symbolize = llvm_symbolize(symbolizer(ndk), binary) if ndk else lambda crash: crash
        report = triage(_target(binary, serial), crashes.resolve(), minimised, seconds, symbolize)
    except (BuildError, TargetError) as error:
        raise _fail(error) from error
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        return
    for bucket in report.buckets:
        echo(f"{bucket.error} ({len(bucket.testcases)} inputs)")
        for frame in bucket.frames:
            echo(f"    {frame}")
        if bucket.minimised:
            echo(f"  minimised: {bucket.minimised} ({Path(bucket.minimised).stat().st_size} bytes)")
    if report.not_reproduced:
        echo(f"not reproduced: {len(report.not_reproduced)}")
