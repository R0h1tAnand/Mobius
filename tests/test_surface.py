import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mobius.cli import app
from mobius.ipc.surface import analyze_surface

# binder.dex is assembled from fixtures/binder/*.smali with `smali a`.
# AndroidManifest.bin.xml is AndroidManifest.xml compiled with `aapt2 link`.
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(FIXTURES / "AndroidManifest.bin.xml", "AndroidManifest.xml")
        archive.write(FIXTURES / "binder.dex", "classes.dex")
    return path


def test_exported_components_and_their_guards(apk: Path) -> None:
    components = {c.name: c for c in analyze_surface(apk).exported}
    assert "com.example.Hidden" not in components
    # Exported implicitly through its intent filter, with no permission.
    assert components["com.example.Main"].guards[0].open
    assert components["com.example.Open"].guards[0].level == "normal"
    assert components["com.example.Open"].guards[0].open
    assert not components["com.example.Guarded"].guards[0].open
    read, write = components["com.example.Data"].guards
    assert not read.open
    assert write.open


def test_binder_checks_include_those_in_subclasses(apk: Path) -> None:
    binders = {b.name: b for b in analyze_surface(apk).binders}
    stub = binders["com.example.IService$Stub"]
    assert stub.implementations == ["com.example.Impl"]
    assert stub.permission_checks == ["enforceCallingPermission"]
    assert stub.parcel_reads == ["createByteArray", "readInt"]
    assert binders["com.example.OpenBinder"].permission_checks == []


def test_surface_command_flags_unchecked_binder(apk: Path) -> None:
    result = CliRunner().invoke(app, ["surface", str(apk)])
    assert result.exit_code == 0
    assert "! binder com.example.OpenBinder  no caller check found" in result.output


def test_missing_manifest_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "empty.apk"
    with zipfile.ZipFile(path, "w"):
        pass
    assert analyze_surface(path).errors == ["AndroidManifest.xml: not found"]
