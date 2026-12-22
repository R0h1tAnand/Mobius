"""Settings in AndroidManifest.xml that weaken an app."""

from lxml import etree

from mobius.audit.models import Finding
from mobius.ipc.manifest import components

_ANDROID = "{http://schemas.android.com/apk/res/android}"
_WHERE = "AndroidManifest.xml"


def check_manifest(root: etree._Element) -> list[Finding]:
    application = root.find("application")
    if application is None:
        return []
    sdk = root.find("uses-sdk")
    try:
        target = int(str(sdk.get(_ANDROID + "targetSdkVersion"))) if sdk is not None else 0
    except ValueError:
        target = 0

    def flag(name: str) -> str | None:
        value = application.get(_ANDROID + name)
        return None if value is None else str(value)

    found = []

    def add(rule: str, severity: str, title: str, detail: str, location: str = _WHERE) -> None:
        finding = Finding(
            rule=rule, severity=severity, title=title, detail=detail, location=location
        )
        found.append(finding)

    if flag("debuggable") == "true":
        add("debuggable", "high", "App is debuggable", "Any adb user can run code as the app.")
    if flag("testOnly") == "true":
        add("test-only", "medium", "Test-only build", "android:testOnly is set.")
    if flag("allowBackup") != "false":
        add("backup", "low", "App data can be backed up", "android:allowBackup is not false.")
    cleartext = flag("usesCleartextTraffic")
    if cleartext == "true" or (cleartext is None and 0 < target < 28):
        add("cleartext", "medium", "Cleartext traffic allowed", "Plain HTTP is permitted.")
    for component, exported in components(root):
        if not (exported and component.enabled):
            continue
        for guard in component.guards:
            if guard.permission and guard.level in {"normal", "dangerous"}:
                add(
                    "weak-permission",
                    "medium",
                    "Exported component behind a permission any app can request",
                    f"{guard.permission} is {guard.level}.",
                    component.name,
                )
        if component.kind == "provider" and any(g.open for g in component.guards):
            add(
                "open-provider",
                "high",
                "Content provider open to any app",
                f"content://{component.authorities}",
                component.name,
            )
    return found
