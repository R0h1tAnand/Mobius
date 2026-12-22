import pytest

from mobius.binary.native import UnsupportedBinary, analyze_native


def test_elf_imports_exports_and_mitigations(elf_library: bytes) -> None:
    (report,) = analyze_native(elf_library, "lib.so")
    assert report.format == "ELF"
    assert "strcpy" in report.imports
    assert "Java_com_example_Native_copy" in report.exports
    assert report.mitigations.relro == "full"
    assert report.mitigations.stack_canary
    assert report.mitigations.nx
    assert ("strcpy", "unbounded copy") in {(r.symbol, r.category) for r in report.risky_imports}


def test_macho_names_lose_leading_underscore(macho_object: bytes) -> None:
    (report,) = analyze_native(macho_object, "fixture.o")
    assert report.format == "Mach-O"
    assert report.arch == "ARM64"
    assert "strcpy" in report.imports
    assert report.mitigations.stack_canary


def test_rejects_other_files() -> None:
    with pytest.raises(UnsupportedBinary):
        analyze_native(b"not a binary", "junk")
