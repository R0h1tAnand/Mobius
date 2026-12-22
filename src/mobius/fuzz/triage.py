"""Grouping crashing inputs by signature and shrinking one example of each."""

import subprocess
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel

from mobius.fuzz.signature import Crash, Frame, parse_crash, source_frame, trim
from mobius.fuzz.target import Target

Symbolize = Callable[[Crash], Crash]


class Bucket(BaseModel):
    signature: str
    error: str
    frames: list[str]
    testcases: list[str]
    minimised: str | None = None


class TriageReport(BaseModel):
    buckets: list[Bucket]
    not_reproduced: list[str]


def frames_from_symbolizer(output: str) -> list[Frame]:
    """Read llvm-symbolizer's function and file:line:column pairs, innermost inline first."""
    lines = [line for line in output.splitlines() if line]
    frames = []
    for function, location in zip(lines[::2], lines[1::2], strict=False):
        if function == "??":
            continue
        path, line, _ = location.rsplit(":", 2)
        if frame := source_frame(function, path, line):
            frames.append(frame)
    return frames


def llvm_symbolize(symbolizer: Path, binary: Path) -> Symbolize:
    """Resolve module+offset frames, which Android reports, using the unstripped host binary."""

    def resolve(frame: Frame) -> list[Frame]:
        if not frame.offset or frame.module != binary.name:
            return [frame]
        command = [str(symbolizer), f"--obj={binary}", "--inlines", "--demangle", frame.offset]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        # An unresolved address stays as it was; a resolved runtime frame is dropped.
        return [frame] if result.stdout.startswith("??") else frames_from_symbolizer(result.stdout)

    def symbolize(crash: Crash) -> Crash:
        frames = [resolved for frame in crash.frames for resolved in resolve(frame)]
        return crash.model_copy(update={"frames": trim(frames)})

    return symbolize


def triage(
    target: Target,
    crashes: Path,
    minimised: Path | None = None,
    seconds: int = 30,
    symbolize: Symbolize = lambda crash: crash,
) -> TriageReport:
    """Reproduce every file under crashes. AFL++ and libFuzzer directory layouts both work."""

    def run(testcase: Path) -> Crash | None:
        crash = parse_crash(target.reproduce(testcase))
        return None if crash is None else symbolize(crash)

    buckets: dict[str, Bucket] = {}
    examples: dict[str, Path] = {}
    not_reproduced = []
    for testcase in sorted(crashes.iterdir()):
        if not testcase.is_file() or testcase.name == "README.txt":
            continue
        crash = run(testcase)
        if crash is None:
            not_reproduced.append(testcase.name)
            continue
        signature = crash.signature
        bucket = buckets.setdefault(
            signature,
            Bucket(
                signature=signature,
                error=crash.error,
                frames=[str(f) for f in crash.frames],
                testcases=[],
            ),
        )
        bucket.testcases.append(testcase.name)
        best = examples.get(signature)
        if best is None or testcase.stat().st_size < best.stat().st_size:
            examples[signature] = testcase

    if minimised is not None:
        minimised.mkdir(parents=True, exist_ok=True)
        for number, (signature, example) in enumerate(examples.items(), 1):
            output = minimised.resolve() / f"crash-{number}"
            output.unlink(missing_ok=True)
            target.minimise(example, output, seconds)
            # Shrinking can wander into a different bug; keep the original if it did.
            smaller = run(output) if output.is_file() else None
            if smaller is None or smaller.signature != signature:
                output.write_bytes(example.read_bytes())
            buckets[signature].minimised = str(output)

    return TriageReport(buckets=list(buckets.values()), not_reproduced=not_reproduced)
