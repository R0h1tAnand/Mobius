"""An ELF file opened for disassembly: its functions and where their calls go."""

import re
from pathlib import Path

import capstone
import lief

from mobius.binary.native import UnsupportedBinary

lief.logging.disable()

NUMBER = re.compile(r"#?-?0x[0-9a-f]+|#-?\d+")
_UNNAMED_LIMIT = 4096


class ElfImage:
    def __init__(self, source: Path | bytes, name: str) -> None:
        elf = lief.ELF.parse(list(source) if isinstance(source, bytes) else str(source))
        if elf is None:
            raise UnsupportedBinary(f"{name}: not a readable ELF file")
        machine = elf.header.machine_type
        if machine == lief.ELF.ARCH.X86_64:
            self.disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            self.arm = False
        elif machine == lief.ELF.ARCH.AARCH64:
            self.disassembler = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            self.arm = True
        else:
            raise UnsupportedBinary(f"{name}: only x86_64 and ARM64 can be disassembled")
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

    def read(self, address: int, size: int) -> bytes:
        return bytes(self.elf.get_content_from_virtual_address(address, size))

    def stub_name(self, address: int) -> str | None:
        """The symbol a PLT stub at this address jumps to."""
        page = 0
        for i in self.disassembler.disasm(self.read(address, 16), address):
            numbers = [int(n.lstrip("#"), 0) for n in NUMBER.findall(i.op_str)]
            if self.arm:
                if i.mnemonic == "adrp" and numbers:
                    page = numbers[-1]
                elif i.mnemonic == "ldr" and page:
                    return self.got.get(page + (numbers[-1] if numbers else 0))
            elif i.mnemonic.endswith("jmp") and "rip + " in i.op_str:
                offset = int(i.op_str.split("rip + ")[1].rstrip("]"), 0)
                return self.got.get(i.address + i.size + offset)
        return None

    def calls(self, start: int, size: int | None) -> list[str | int]:
        """Callees of the code at start: a name, or the address of an unnamed function.

        With no size, as for a stripped local function, reading stops at the first return.
        """
        found: list[str | int] = []
        for i in self.disassembler.disasm(self.read(start, size or _UNNAMED_LIMIT), start):
            direct = i.mnemonic in ({"bl", "b"} if self.arm else {"call", "jmp"})
            numbers = NUMBER.findall(i.op_str)
            if direct and len(numbers) == 1 and i.op_str == numbers[0]:
                target = int(numbers[0].lstrip("#"), 0)
                end = start + (size or _UNNAMED_LIMIT)
                inside = start <= target < end
                if i.mnemonic in {"bl", "call"} or not inside:
                    callee = self.names.get(target) or self.stub_name(target) or target
                    found.append(callee)
            if size is None and i.mnemonic in {"ret", "jmp", "b"}:
                break
        return found
