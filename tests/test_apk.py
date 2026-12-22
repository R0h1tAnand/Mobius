import json
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mobius.binary.apk import analyze_apk
from mobius.binary.jni import symbol_names
from mobius.cli import app

# Assembled from fixtures/Native.smali with `smali a`.
DEX = Path(__file__).parent / "fixtures" / "classes.dex"


@pytest.fixture
def apk(tmp_path: Path, elf_library: bytes) -> Path:
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", DEX.read_bytes())
        archive.writestr("lib/x86_64/libsample.so", elf_library)
        archive.writestr("lib/x86_64/libbroken.so", b"garbage")
    return path


def test_native_methods_are_bound_to_libraries(apk: Path) -> None:
    report = analyze_apk(apk)
    bound = {m.method: m.libraries for m in report.native_methods}
    assert bound["copy"] == ["lib/x86_64/libsample.so"]
    assert bound["missing_impl"] == []
    assert any("libbroken.so" in error for error in report.errors)


def test_jni_names_are_escaped_and_overload_qualified() -> None:
    short, long = symbol_names("La/b_c$D;", "do_it", "(I Ljava/lang/String; [B)V")
    assert short == "Java_a_b_1c_00024D_do_1it"
    assert long == short + "__ILjava_lang_String_2_3B"


def test_analyze_prints_json(apk: Path) -> None:
    result = CliRunner().invoke(app, ["analyze", str(apk), "--json"])
    assert result.exit_code == 0
    assert json.loads(result.output)["name"] == "sample.apk"


def test_analyze_reports_unsupported_file(tmp_path: Path) -> None:
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"junk")
    result = CliRunner().invoke(app, ["analyze", str(junk)])
    assert result.exit_code == 1
    assert "not a readable" in result.output
