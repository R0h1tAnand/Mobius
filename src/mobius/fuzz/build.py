"""Compiling harnesses with sanitizers, for the host or for an x86_64 Android guest."""

import subprocess
from enum import StrEnum
from pathlib import Path

_API_LEVEL = 33


class Engine(StrEnum):
    LIBFUZZER = "libfuzzer"
    AFL = "afl"


class BuildError(RuntimeError):
    pass


def ndk_compiler(ndk: Path) -> Path:
    name = f"x86_64-linux-android{_API_LEVEL}-clang++"
    compiler = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin" / name
    if not compiler.is_file():
        raise BuildError(f"not an NDK: {compiler} is missing")
    return compiler


def build_command(
    sources: list[Path], output: Path, engine: Engine, ndk: Path | None = None
) -> list[str]:
    if ndk is not None:
        if engine is Engine.AFL:
            raise BuildError("AFL++ builds are host only")
        compiler = str(ndk_compiler(ndk))
    else:
        compiler = "afl-clang-fast++" if engine is Engine.AFL else "clang++"
    command = [
        compiler,
        "-g",
        "-O1",
        "-std=c++17",
        "-fno-omit-frame-pointer",
        "-fsanitize=fuzzer,address,undefined",
        "-fno-sanitize-recover=undefined",
    ]
    if ndk is not None:
        # Static runtimes leave a single file to push to the device.
        # The NDK libFuzzer does not provide the stack depth symbol.
        command += ["-static-libstdc++", "-static-libsan", "-fno-sanitize-coverage=stack-depth"]
    for directory in dict.fromkeys(source.parent for source in sources):
        command += ["-I", str(directory)]
    return [*command, *map(str, sources), "-o", str(output)]


def symbolizer(ndk: Path) -> Path:
    return ndk_compiler(ndk).parent / "llvm-symbolizer"


def build(sources: list[Path], output: Path, engine: Engine, ndk: Path | None = None) -> Path:
    command = build_command(sources, output, engine, ndk)
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except FileNotFoundError as error:
        raise BuildError(f"compiler not found: {command[0]}") from error
    if result.returncode != 0:
        raise BuildError(result.stderr.strip())
    return output
