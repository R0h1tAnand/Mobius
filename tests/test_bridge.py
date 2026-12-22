import shlex
import zipfile
from pathlib import Path

from mobius.ipc.models import Component
from mobius.reach.analyze import analyze_reach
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
