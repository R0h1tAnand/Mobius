from typing import Any

from mobius.instrument.verify import hook_for, verify_path
from mobius.reach.models import ReachPath

PATH = ReachPath(
    component="com.example.Main",
    open=True,
    category="command execution",
    severity="high",
    steps=[],
    poc=["adb shell 'am start -n com.example/.Main'"],
)


def run(events_before: int, events_after: int) -> str:
    """Stand in for the device: the app calls exec before and/or after the launch."""
    event = {"type": "java", "target": "java.lang.Runtime.exec"}
    launched: list[str] = []

    def tracer(package: str, config: Any, on_event: Any, serial: Any, duration: float) -> None:
        for _ in range(events_before):
            on_event(event)
        import time

        time.sleep(duration)
        for _ in range(events_after):
            on_event(event)

    check = verify_path(
        "com.example",
        PATH,
        "Runtime.exec",
        wait=0.1,
        settle=0.05,
        tracer=tracer,
        run=lambda command, serial: launched.append(command) or "",
    )
    assert launched == PATH.poc
    return check.result


def test_tells_a_triggered_call_from_one_at_startup() -> None:
    assert run(0, 1) == "observed"
    assert run(1, 0) == "startup"
    assert run(0, 0) == "not-observed"


def test_hooks_java_and_libc_sinks() -> None:
    assert hook_for("WebView.loadUrl")[0] == "android.webkit.WebView.loadUrl"
    assert hook_for("DexClassLoader.<init>")[0] == "dalvik.system.DexClassLoader.$init"
    assert hook_for("strcpy")[0] == "libc.so!strcpy"
