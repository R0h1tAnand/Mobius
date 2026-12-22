import shlex
import zipfile
from pathlib import Path

from mobius.ipc.models import Component
from mobius.reach.analyze import analyze_reach
from mobius.reach.java import _fixed_arguments
from mobius.reach.poc import commands

FIXTURES = Path(__file__).parent / "fixtures"


def test_traces_javascript_interfaces(tmp_path: Path) -> None:
    apk = tmp_path / "bridge.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.write(FIXTURES / "AndroidManifest.bin.xml", "AndroidManifest.xml")
        archive.write(FIXTURES / "bridge.dex", "classes.dex")
    (path,) = analyze_reach(apk).paths
    assert (path.source, path.component) == ("webview", "com.example.Bridge")
    assert path.category == "command execution"


def test_poc_commands_cannot_run_what_the_app_names() -> None:
    """Both the local and the device shell must see the hostile name as one word."""
    hostile = "com.example.A$(touch /tmp/x);'\"`id`"
    component = Component(kind="activity", name=hostile, enabled=True, guards=[], actions=[])
    (command,) = commands(component, "com.example")
    local = shlex.split(command)
    assert local[:2] == ["adb", "shell"] and len(local) == 3
    assert shlex.split(local[2])[-1] == f"com.example/{hostile}"


def test_marks_calls_given_only_constants() -> None:
    exec_ = "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;"
    const = ("const-string", "v1, 'id'", 4)
    call = ("invoke-virtual", f"v0, v1, {exec_}", 6)
    assert _fixed_arguments([const, call])
    # Overwritten by a result before the call.
    assert not _fixed_arguments([const, ("move-result-object", "v1", 2), call])
    # A jump lands between the constant and the call, bringing another value.
    assert not _fixed_arguments([("if-nez", "v2, +004h", 4), const, call])
    # A parameter: nothing sets it.
    assert not _fixed_arguments([call])
