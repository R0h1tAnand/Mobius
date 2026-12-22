"""ELF and Mach-O parsing."""

from collections.abc import Iterable

import lief

from mobius.binary.models import Mitigations, NativeReport
from mobius.binary.risky import find_risky

lief.logging.disable()

_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1


class UnsupportedBinary(ValueError):
    pass


def analyze_native(data: bytes, name: str) -> list[NativeReport]:
    """Analyse an ELF or Mach-O image. Universal Mach-O files yield one report per slice."""
    raw = list(data)
    if data.startswith(b"\x7fELF"):
        elf = lief.ELF.parse(raw)
        if elf is not None:
            return [_elf_report(elf, name)]
    else:
        fat = lief.MachO.parse(raw)
        if fat is not None:
            return [_macho_report(macho, name) for macho in fat]
    raise UnsupportedBinary(f"{name}: not a readable ELF or Mach-O file")


def _symbol_names(symbols: Iterable[lief.Symbol], prefix: str = "") -> list[str]:
    # Drop ELF version suffixes (strcpy@GLIBC_2.2.5) and the Mach-O leading underscore.
    names = {str(s.name).split("@")[0].removeprefix(prefix) for s in symbols}
    return sorted(names - {""})


def _elf_report(elf: lief.ELF.Binary, name: str) -> NativeReport:
    imports = _symbol_names(elf.imported_symbols)
    return NativeReport(
        name=name,
        format="ELF",
        arch=elf.header.machine_type.name,
        libraries=[str(lib) for lib in elf.libraries],
        imports=imports,
        exports=_symbol_names(elf.exported_symbols),
        mitigations=Mitigations(
            pie=elf.is_pie,
            stack_canary="__stack_chk_fail" in imports,
            nx=elf.has_nx,
            relro=_relro(elf),
            fortify=any(s.endswith("_chk") and s != "__stack_chk_fail" for s in imports),
        ),
        risky_imports=find_risky(imports),
    )


def _relro(elf: lief.ELF.Binary) -> str:
    if not elf.has(lief.ELF.Segment.TYPE.GNU_RELRO):
        return "none"
    tag = lief.ELF.DynamicEntry.TAG
    for entry in elf.dynamic_entries:
        if (
            entry.tag == tag.BIND_NOW
            or (entry.tag == tag.FLAGS and entry.value & _DF_BIND_NOW)
            or (entry.tag == tag.FLAGS_1 and entry.value & _DF_1_NOW)
        ):
            return "full"
    return "partial"


def _macho_report(macho: lief.MachO.Binary, name: str) -> NativeReport:
    imports = _symbol_names(macho.imported_symbols, prefix="_")
    return NativeReport(
        name=name,
        format="Mach-O",
        arch=macho.header.cpu_type.name,
        libraries=[str(lib.name) for lib in macho.libraries],
        imports=imports,
        exports=_symbol_names(macho.exported_symbols, prefix="_"),
        mitigations=Mitigations(
            pie=macho.is_pie,
            stack_canary="__stack_chk_fail" in imports,
        ),
        risky_imports=find_risky(imports),
    )
