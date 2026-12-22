import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mobius.binary.diff import diff_libraries
from mobius.cli import app

OLD = """
#include <string.h>
int helper(int x) { return x * 3 + 1; }
void parse(char *out, const char *in) { strcpy(out, in); }
int removed_later(int x) { return x - 7; }
int caller(int x) { return helper(x) + 2; }
"""

# The fix: bound the copy. The extra code also moves the functions around it.
NEW = """
#include <string.h>
int helper(int x) { return x * 3 + 1; }
void parse(char *out, const char *in) { strncpy(out, in, 15); out[15] = 0; }
int added_later(int x) { return x ^ 0x55; }
int caller(int x) { return helper(x) + 2; }
"""


def _library(tmp_path: Path, name: str, source: str) -> Path:
    if not shutil.which("clang"):
        pytest.skip("clang is required")
    path = tmp_path / f"{name}.c"
    path.write_text(source)
    output = tmp_path / f"{name}.so"
    subprocess.run(
        ["clang", "-O1", "-fno-builtin", "-shared", "-fPIC", str(path), "-o", str(output)],
        check=True,
    )
    return output


def test_diff_finds_the_patched_function_and_ignores_moved_code(tmp_path: Path) -> None:
    report = diff_libraries(_library(tmp_path, "old", OLD), _library(tmp_path, "new", NEW))
    assert report.added == ["added_later"]
    assert report.removed == ["removed_later"]
    assert [c.name for c in report.changed] == ["parse"]
    diff = "\n".join(report.changed[0].diff)
    # Calls through the PLT are named, so the replaced function is visible.
    assert "strcpy" in diff
    assert "strncpy" in diff


def test_diff_command_rejects_non_elf(tmp_path: Path) -> None:
    junk = tmp_path / "junk"
    junk.write_bytes(b"junk")
    result = CliRunner().invoke(app, ["diff", str(junk), str(junk)])
    assert result.exit_code == 1
