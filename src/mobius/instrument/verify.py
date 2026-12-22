"""Start a path's component on a test device and watch whether the dangerous call runs."""

import shlex
import subprocess
import threading
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel

from mobius.instrument.hooks import JavaHook, NativeHook, TraceConfig
from mobius.instrument.trace import trace
from mobius.reach.models import ReachPath, ReachReport
from mobius.reach.sinks import JAVA_SINKS

_SETTLE = 4.0  # Seconds for the app to start before the component is launched.


class Check(BaseModel):
    component: str
    sink: str
    command: str
    # observed: ran after the command. startup: had already run before it. not-observed.
    result: str
    detail: str = ""


def hook_for(label: str) -> tuple[str, TraceConfig]:
    """The trace target that stands for a sink, and how to hook it."""
    for class_name, method in JAVA_SINKS:
        if label == f"{class_name.rsplit('.', 1)[-1]}.{method}":
            name = "$init" if method == "<init>" else method
            hook = JavaHook(className=class_name, method=name)
            return f"{class_name}.{name}", TraceConfig(java=[hook])
    native = NativeHook(library="libc.so", symbol=label)
    return f"libc.so!{label}", TraceConfig(native=[native])


def candidates(reach: ReachReport) -> list[ReachPath]:
    """Paths a single command can drive: another app, no tap, no permission."""
    return [
        p
        for p in reach.paths
        if p.source == "app" and p.open and not (p.needs_tap or p.fixed) and p.poc
    ]


def run_command(command: str, serial: str | None) -> str:
    arguments = shlex.split(command)
    if serial:
        arguments[1:1] = ["-s", serial]
    done = subprocess.run(arguments, capture_output=True, text=True, timeout=30)
    return (done.stdout + done.stderr).strip()


def verify_path(
    package: str,
    path: ReachPath,
    label: str,
    serial: str | None = None,
    wait: float = 10.0,
    tracer: Callable[..., None] = trace,
    run: Callable[[str, str | None], str] = run_command,
    settle: float = _SETTLE,
) -> Check:
    target, config = hook_for(label)
    command = path.poc[0]
    hits: list[bool] = []  # For each call seen, whether the command had been sent.
    sent = threading.Event()
    outcome: list[str] = []
    errors: list[str] = []

    def on_event(event: dict[str, Any]) -> None:
        if event.get("type") == "error":
            errors.append(str(event.get("message")))
        elif event.get("type") in {"java", "native"} and event.get("target") == target:
            hits.append(sent.is_set())

    def launch() -> None:
        sent.set()
        try:
            outcome.append(run(command, serial))
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(str(error))

    timer = threading.Timer(settle, launch)
    timer.start()
    try:
        tracer(package, config, on_event, serial, settle + wait)
    finally:
        timer.cancel()

    if any(hits):
        result = "observed"
    elif hits:
        result = "startup"
    else:
        result = "not-observed"
    detail = "; ".join(errors) or next((o for o in outcome if "Error" in o), "")
    return Check(
        component=path.component, sink=label, command=command, result=result, detail=detail[:300]
    )
