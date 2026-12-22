"""Turning sanitizer and libFuzzer output into a signature that groups duplicate crashes."""

import re

from pydantic import BaseModel

FRAMES_IN_SIGNATURE = 3

_ERRORS = (
    re.compile(r"ERROR: (?:AddressSanitizer|HWAddressSanitizer): ([\w-]+)"),
    re.compile(r"runtime error: (.+)"),
    re.compile(r"ERROR: libFuzzer: (deadly signal|timeout|out-of-memory)"),
)
_FRAME = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+\s+(.*)$")
_SYMBOL = re.compile(r"^in (.+?) (\S+?)(?::(\d+))?(?::\d+)?(?: \(BuildId: \w+\))?$")
_MODULE = re.compile(r"^\((\S+?)\+(0x[0-9a-f]+)\)")
_RUNTIME = re.compile(r"^(fuzzer::|__asan|__sanitizer|__interceptor|__ubsan|abort$|raise$)")
_SYSTEM = ("/libc.so", "/libc.so.6", "compiler-rt", "libclang_rt")


class Frame(BaseModel):
    function: str | None = None
    location: str | None = None
    module: str | None = None
    offset: str | None = None

    def __str__(self) -> str:
        if self.function:
            return f"{self.function} {self.location}"
        return f"{self.module}+{self.offset}"


class Crash(BaseModel):
    error: str
    frames: list[Frame]

    @property
    def signature(self) -> str:
        return " | ".join([self.error, *map(str, self.frames[:FRAMES_IN_SIGNATURE])])


def source_frame(function: str, path: str, line: str | None) -> Frame | None:
    """A symbolised frame, or None if it belongs to a sanitizer, fuzzer or system library."""
    if _RUNTIME.match(function) or any(part in path for part in _SYSTEM):
        return None
    name = path.rsplit("/", 1)[-1]
    return Frame(function=function, location=f"{name}:{line}" if line else name)


def trim(frames: list[Frame]) -> list[Frame]:
    """Cut the stack at the harness: everything below it is the fuzzing runtime."""
    for index, frame in enumerate(frames):
        if frame.function == "LLVMFuzzerTestOneInput":
            return frames[: index + 1]
    return frames


def _parse_frame(body: str) -> Frame | None:
    if match := _SYMBOL.match(body):
        return source_frame(*match.groups())
    if match := _MODULE.match(body):
        module, offset = match.groups()
        if module.endswith(_SYSTEM):
            return None
        return Frame(module=module.rsplit("/", 1)[-1], offset=offset)
    return None


def parse_crash(output: str) -> Crash | None:
    """Return the first error in the output with its stack, or None if there is no error."""
    error = None
    frames: list[Frame] = []
    in_stack = False
    for line in output.splitlines():
        if error is None:
            for pattern in _ERRORS:
                if match := pattern.search(line):
                    error = match.group(1).strip()
                    break
            continue
        if match := _FRAME.match(line):
            # A second frame #0 starts another stack, such as where memory was allocated.
            if match.group(1) == "0" and in_stack:
                break
            in_stack = True
            if frame := _parse_frame(match.group(2)):
                frames.append(frame)
        elif in_stack:
            break
    return None if error is None else Crash(error=error, frames=trim(frames))
