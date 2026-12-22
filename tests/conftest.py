import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = """
extern char *strcpy(char *, const char *);
void Java_com_example_Native_copy(const char *s) {
    char b[16];
    strcpy(b, s);
    __builtin_printf("%s", b);
}
"""


def _compile(tmp_path: Path, output: str, *flags: str) -> bytes:
    if not shutil.which("clang"):
        pytest.skip("clang is required to build fixtures")
    source = tmp_path / "fixture.c"
    source.write_text(SOURCE)
    target = tmp_path / output
    subprocess.run(
        ["clang", "-fstack-protector-all", *flags, str(source), "-o", str(target)], check=True
    )
    return target.read_bytes()


@pytest.fixture
def elf_library(tmp_path: Path) -> bytes:
    return _compile(tmp_path, "lib.so", "-shared", "-fPIC", "-Wl,-z,relro,-z,now")


@pytest.fixture
def macho_object(tmp_path: Path) -> bytes:
    return _compile(tmp_path, "fixture.o", "-target", "arm64-apple-macos11", "-c")
