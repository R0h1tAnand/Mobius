"""Spawn an app with the tracing agent and stream what it reports."""

import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import frida

from mobius.instrument.hooks import TraceConfig

AGENTS = Path(__file__).parents[3] / "agents"


def build_agent() -> str:
    if not (AGENTS / "node_modules").is_dir():
        raise FileNotFoundError(f"agent dependencies missing: run `npm ci` in {AGENTS}")
    compiler = frida.Compiler()  # type: ignore[no-untyped-call]
    return str(compiler.build("src/trace.ts", project_root=str(AGENTS)))


def trace(
    package: str,
    config: TraceConfig,
    on_event: Callable[[dict[str, Any]], None],
    serial: str | None = None,
    duration: float | None = None,
) -> None:
    """Trace until the app exits, duration elapses or the user interrupts."""
    source = build_agent()
    device = frida.get_device(serial, timeout=10) if serial else frida.get_usb_device(timeout=10)
    pid = device.spawn([package])
    finished = threading.Event()

    def on_message(message: Any, data: bytes | None) -> None:
        if message["type"] == "send":
            on_event(message["payload"])
        else:
            on_event({"type": "error", "message": message.get("description", str(message))})

    session = device.attach(pid)
    try:
        session.on("detached", lambda *_: finished.set())
        script = session.create_script(source)
        script.on("message", on_message)
        script.load()
        script.exports_sync.start(config.model_dump())
        device.resume(pid)
        finished.wait(duration)
    except KeyboardInterrupt:
        pass
    finally:
        if not finished.is_set():
            session.detach()
