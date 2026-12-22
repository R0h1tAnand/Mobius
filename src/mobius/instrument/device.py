"""Preparing a rooted emulator for instrumentation."""

import subprocess
from pathlib import Path

REMOTE = "/data/local/tmp/frida-server"


class DeviceError(RuntimeError):
    pass


def _adb(serial: str | None, *arguments: str) -> str:
    command = ["adb", *(["-s", serial] if serial else []), *arguments]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise DeviceError((result.stderr or result.stdout).strip())
    return result.stdout.strip()


def start_frida_server(server: Path, serial: str | None = None) -> None:
    if "cannot run as root" in _adb(serial, "root"):
        raise DeviceError("adb cannot get root: use a Google APIs image, not a Google Play one")
    _adb(serial, "wait-for-device")
    _adb(serial, "push", str(server), REMOTE)
    _adb(serial, "shell", f"chmod 700 {REMOTE} && {REMOTE} -D")
