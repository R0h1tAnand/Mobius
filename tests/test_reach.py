import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mobius.cli import app
from mobius.ipc.models import Component
from mobius.reach.analyze import _Graph, analyze_reach
from mobius.reach.java import Method, Program
from mobius.reach.native import choose_libraries

# reach.dex is assembled from fixtures/reach/*.smali with `smali a`. Main is exported.
FIXTURES = Path(__file__).parent / "fixtures"

# The copy is two calls down, through a local function.
NATIVE = """
extern char *strcpy(char *, const char *);
__attribute__((noinline)) static void helper(const char *s) {
    char b[16];
    strcpy(b, s);
    __builtin_printf("%s", b);
}
void Java_com_example_Native_copy(const char *s) { helper(s); }
"""


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    if not shutil.which("clang"):
        pytest.skip("clang is required")
    source = tmp_path / "n.c"
    source.write_text(NATIVE)
    library = tmp_path / "libn.so"
    subprocess.run(
        ["clang", "-O1", "-fno-builtin", "-shared", "-fPIC", str(source), "-o", str(library)],
        check=True,
    )
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(FIXTURES / "AndroidManifest.bin.xml", "AndroidManifest.xml")
        archive.write(FIXTURES / "reach.dex", "classes.dex")
        archive.write(library, "lib/x86_64/libn.so")
    return path


def test_follows_launch_callback_jni_and_native_calls(apk: Path) -> None:
    report = analyze_reach(apk)
    labels = {n.id: n.label for n in report.nodes}
    (path,) = [p for p in report.paths if p.category == "unbounded copy"]
    assert path.component == "com.example.Main"
    assert path.open
    assert [s.via for s in path.steps] == [
        "entry",
        "entry",
        "launch",
        "tap",
        "call",
        "jni",
        "call",
        "call",
    ]
    assert labels[path.steps[-1].node] == "strcpy"
    assert report.unresolved_native_methods == 1


def test_finds_java_sinks(apk: Path) -> None:
    categories = {p.category for p in analyze_reach(apk).paths}
    assert "command execution" in categories


def test_paths_needing_a_tap_rank_last(apk: Path) -> None:
    paths = analyze_reach(apk).paths
    assert [(p.category, p.needs_tap) for p in paths] == [
        ("command execution", False),
        ("unbounded copy", True),
    ]


def test_each_call_site_gets_its_own_path(apk: Path) -> None:
    ids = [p.steps[-1].node for p in analyze_reach(apk).paths]
    assert len(ids) == len(set(ids))
    assert all("@" in node for node in ids)


def test_picks_one_readable_build_per_library() -> None:
    chosen, skipped = choose_libraries(["lib/x86_64/a.so", "lib/arm64-v8a/a.so", "lib/x86/b.so"])
    assert chosen == ["lib/arm64-v8a/a.so"]
    assert skipped == ["b.so"]


def test_reach_command_prints_paths(apk: Path) -> None:
    result = CliRunner().invoke(app, ["reach", str(apk)])
    assert result.exit_code == 0
    assert "strcpy" in result.output


def test_entry_methods_are_inherited_from_app_classes() -> None:
    base, child = "Lcom/example/Base;", "Lcom/example/Child;"
    program = Program(supers={child: base, base: "Landroid/app/Activity;"})
    for owner, name in [(base, "onCreate"), (base, "onStart"), (child, "onStart")]:
        program.methods.setdefault(owner, {})[name + "()V"] = Method(owner, name, "()V")
    component = Component(
        kind="activity", name="com.example.Child", enabled=True, guards=[], actions=[]
    )
    graph = _Graph(program, [component])
    targets = [t for t, _ in graph.edges(graph.component_node(component))]
    assert targets == [f"java:{child}->onStart()V", f"java:{base}->onCreate()V"]


def test_names_toolkits_it_cannot_trace(apk: Path) -> None:
    with zipfile.ZipFile(apk, "a") as archive:
        archive.writestr("lib/x86/libflutter.so", b"")
    assert analyze_reach(apk).frameworks == ["Flutter (Dart)"]


def test_reads_split_apks(apk: Path, tmp_path: Path) -> None:
    """An XAPK keeps code in the base APK and libraries in a split."""
    base, split = tmp_path / "base.apk", tmp_path / "config.x86_64.apk"
    with (
        zipfile.ZipFile(apk) as whole,
        zipfile.ZipFile(base, "w") as b,
        zipfile.ZipFile(split, "w") as s,
    ):
        for name in whole.namelist():
            (s if name.startswith("lib/") else b).writestr(name, whole.read(name))
        s.writestr("AndroidManifest.xml", b"split manifest")
    xapk = tmp_path / "app.xapk"
    with zipfile.ZipFile(xapk, "w") as out:
        out.write(split, split.name)
        out.write(base, base.name)
    expected = [p.category for p in analyze_reach(apk).paths]
    assert [p.category for p in analyze_reach(xapk).paths] == expected
