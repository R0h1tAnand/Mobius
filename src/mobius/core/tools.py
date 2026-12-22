"""Discovery of the external tools Mobius drives."""

import shutil
from dataclasses import dataclass


@dataclass(frozen=True)
class Tool:
    name: str
    used_for: str


@dataclass(frozen=True)
class ToolStatus:
    tool: Tool
    path: str | None


TOOLS = (
    Tool("adb", "talking to the emulator"),
    Tool("ghidra", "decompilation and call graphs"),
    Tool("jadx", "reading DEX as Java"),
    Tool("apktool", "decoding APK resources"),
    Tool("clang", "building harnesses"),
    Tool("cmake", "building harnesses"),
    Tool("afl-fuzz", "host fuzzing"),
    Tool("node", "building Frida agents"),
)


def check_tools(tools: tuple[Tool, ...] = TOOLS) -> list[ToolStatus]:
    return [ToolStatus(tool, shutil.which(tool.name)) for tool in tools]
