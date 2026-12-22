"""adb commands that start an exported component, to try a finding on a test device."""

import shlex

from mobius.ipc.models import Component


def _command(*arguments: str) -> str:
    # Names come from the APK. Quote for the device's shell, then for the local one,
    # so that pasting the command cannot run anything the app's author chose.
    return f"adb shell {shlex.quote(shlex.join(arguments))}"


def commands(component: Component, package: str) -> list[str]:
    target = f"{package}/{component.name}"
    kind = component.kind.removesuffix("-alias")
    if kind == "activity":
        links = [
            _command("am", "start", "-a", "android.intent.action.VIEW", "-d", link)
            for link in component.deep_links
        ]
        return [_command("am", "start", "-n", target), *links]
    if kind == "service":
        return [_command("am", "start-service", "-n", target)]
    if kind == "receiver":
        actions: list[str] = component.actions or [""]
        return [
            _command("am", "broadcast", "-n", target, *(["-a", action] if action else []))
            for action in actions[:5]
        ]
    return [
        _command("content", "query", "--uri", f"content://{authority}")
        for authority in (component.authorities or "").split(";")
        if authority
    ]
