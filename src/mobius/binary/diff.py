"""Function level comparison of two builds of an ELF library, to find what a patch touched.

Instructions are compared as text with addresses replaced, so code that only moved does
not count as changed. x86_64 and ARM64 are supported.
"""

import difflib
import re
from pathlib import Path

import capstone
import lief
from pydantic import BaseModel

from mobius.binary.native import UnsupportedBinary

lief.logging.disable()

_NUMBER = re.compile(r"#?-?0x[0-9a-f]+|#-?\d+")
_RIP = re.compile(r"rip [+-] (?:0x[0-9a-f]+|\d+)")


class ChangedFunction(BaseModel):
    name: str
    diff: list[str]


class DiffReport(BaseModel):
    added: list[str]
    removed: list[str]
    changed: list[ChangedFunction]
    unchanged: int


class _Image:
    def __init__(self, path: Path) -> None:
        elf = lief.ELF.parse(str(path))
        if elf is None:
            raise UnsupportedBinary(f"{path.name}: not a readable ELF file")
        machine = elf.header.machine_type
        if machine == lief.ELF.ARCH.X86_64:
            self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            self.arm = False
        elif machine == lief.ELF.ARCH.AARCH64:
            self.disassembler = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            self.arm = True
        else:
            raise UnsupportedBinary(f"{path.name}: only x86_64 and ARM64 can be compared")
        self.elf = elf
        self.functions: dict[str, tuple[int, int]] = {}
        for symbol in [*elf.symtab_symbols, *elf.dynamic_symbols]:
            if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.size and symbol.value:
                self.functions.setdefault(str(symbol.name), (symbol.value, symbol.size))
        self.names = {start: name for name, (start, _) in self.functions.items()}
        # GOT slot to imported name, to see through PLT stubs.
        self.got = {
            r.address: str(r.symbol.name)
            for r in elf.pltgot_relocations
            if r.symbol is not None and r.symbol.name
        }

    def _bytes(self, address: int, size: int) -> bytes:
        return bytes(self.elf.get_content_from_virtual_address(address, size))

    def _stub_name(self, address: int) -> str | None:
        """The import a PLT stub at this address jumps to."""
        page = 0
        for i in self.disassembler.disasm(self._bytes(address, 16), address):
            numbers = [int(n.lstrip("#"), 0) for n in _NUMBER.findall(i.op_str)]
            if self.arm:
                if i.mnemonic == "adrp" and numbers:
                    page = numbers[-1]
                elif i.mnemonic == "ldr" and page:
                    return self.got.get(page + (numbers[-1] if numbers else 0))
            elif i.mnemonic.endswith("jmp") and "rip + " in i.op_str:
                offset = int(i.op_str.split("rip + ")[1].rstrip("]"), 0)
                return self.got.get(i.address + i.size + offset)
        return None

    def listing(self, name: str) -> list[str]:
        start, size = self.functions[name]
        lines = []
        pages: set[str] = set()  # ARM64 registers holding a page address from adrp.
        for i in self.disassembler.disasm(self._bytes(start, size), start):
            operands = _RIP.sub("rip + <address>", i.op_str)
            registers = [r.strip() for r in operands.split(",")]
            branch = (
                i.mnemonic in {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}
                or i.mnemonic.startswith("b.")
                if self.arm
                else i.mnemonic.startswith("j") or i.mnemonic == "call"
            )
            if branch and (numbers := _NUMBER.findall(operands)):
                target = int(numbers[-1].lstrip("#"), 0)
                if start <= target < start + size:
                    label = f"+{target - start:#x}"
                else:
                    label = self.names.get(target) or self._stub_name(target) or "<external>"
                operands = operands[: operands.rfind(numbers[-1])] + label
            elif self.arm and i.mnemonic in {"adrp", "adr"}:
                pages.add(registers[0])
                operands = f"{registers[0]}, <address>"
            elif self.arm and pages and any(r.strip("[]!") in pages for r in registers[1:]):
                operands = _NUMBER.sub("<offset>", operands)
            lines.append(f"{i.mnemonic} {operands}".strip())
        return lines


def diff_libraries(old: Path, new: Path) -> DiffReport:
    before, after = _Image(old), _Image(new)
    changed = []
    unchanged = 0
    for name in sorted(before.functions.keys() & after.functions.keys()):
        a, b = before.listing(name), after.listing(name)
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
