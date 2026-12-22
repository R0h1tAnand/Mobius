"""Function level comparison of two builds of an ELF library, to find what a patch touched.

Instructions are compared as text with addresses replaced, so code that only moved does
not count as changed. x86_64 and ARM64 are supported.
"""

import difflib
import re
from pathlib import Path

from pydantic import BaseModel

from mobius.binary.image import NUMBER, ElfImage

_RIP = re.compile(r"rip [+-] (?:0x[0-9a-f]+|\d+)")


class ChangedFunction(BaseModel):
    name: str
    diff: list[str]


class DiffReport(BaseModel):
    added: list[str]
    removed: list[str]
    changed: list[ChangedFunction]
    unchanged: int


def _listing(image: ElfImage, name: str) -> list[str]:
    start, size = image.functions[name]
    lines = []
    pages: set[str] = set()  # ARM64 registers holding a page address from adrp.
    for i in image.disassembler.disasm(image.read(start, size), start):
        operands = _RIP.sub("rip + <address>", i.op_str)
        registers = [r.strip() for r in operands.split(",")]
        branch = (
            i.mnemonic in {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"} or i.mnemonic.startswith("b.")
            if image.arm
            else i.mnemonic.startswith("j") or i.mnemonic == "call"
        )
        if branch and (numbers := NUMBER.findall(operands)):
            target = int(numbers[-1].lstrip("#"), 0)
            if start <= target < start + size:
                label = f"+{target - start:#x}"
            else:
                label = image.names.get(target) or image.stub_name(target) or "<external>"
            operands = operands[: operands.rfind(numbers[-1])] + label
        elif image.arm and i.mnemonic in {"adrp", "adr"}:
            pages.add(registers[0])
            operands = f"{registers[0]}, <address>"
        elif image.arm and pages and any(r.strip("[]!") in pages for r in registers[1:]):
            operands = NUMBER.sub("<offset>", operands)
        lines.append(f"{i.mnemonic} {operands}".strip())
    return lines


def diff_libraries(old: Path, new: Path) -> DiffReport:
    before, after = ElfImage(old, old.name), ElfImage(new, new.name)
    changed = []
    unchanged = 0
    for name in sorted(before.functions.keys() & after.functions.keys()):
        a, b = _listing(before, name), _listing(after, name)
        if a == b:
            unchanged += 1
        else:
            diff = list(difflib.unified_diff(a, b, lineterm="", n=2))[2:]
            changed.append(ChangedFunction(name=name, diff=diff))
    return DiffReport(
        added=sorted(after.functions.keys() - before.functions.keys()),
        removed=sorted(before.functions.keys() - after.functions.keys()),
        changed=changed,
        unchanged=unchanged,
    )
