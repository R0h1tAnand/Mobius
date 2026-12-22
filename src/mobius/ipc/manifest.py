"""Exported components from AndroidManifest.xml."""

from androguard.core.axml import AXMLPrinter
from loguru import logger
from lxml import etree

from mobius.ipc.models import Component, Guard

logger.disable("androguard")

_ANDROID = "{http://schemas.android.com/apk/res/android}"
_KINDS = ("activity", "activity-alias", "service", "receiver", "provider")
_LEVELS = {0: "normal", 1: "dangerous", 2: "signature", 3: "signature"}


def parse_manifest(data: bytes) -> etree._Element:
    root = AXMLPrinter(data).get_xml_obj()
    if root is None:
        raise ValueError("not a binary Android manifest")
    return root


def _attr(element: etree._Element, name: str) -> str | None:
    value = element.get(_ANDROID + name)
    return None if value is None else str(value)


def _number(text: str | None) -> int | None:
    try:
        return int(text, 0) if text else None
    except ValueError:
        return None


def _qualify(name: str, package: str) -> str:
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def exported_components(root: etree._Element) -> list[Component]:
    return [component for component, exported in components(root) if exported]


def components(root: etree._Element) -> list[tuple[Component, bool]]:
    """Every declared component, with whether another app can reach it."""
    package = root.get("package", "")
    levels = {
        _attr(p, "name"): _LEVELS.get((_number(_attr(p, "protectionLevel")) or 0) & 0xF, "unknown")
        for p in root.iter("permission")
    }
    sdk = root.find("uses-sdk")
    target = _number(_attr(sdk, "targetSdkVersion")) if sdk is not None else None
    application = root.find("application")
    if application is None:
        return []
    default_permission = _attr(application, "permission")

    def guard(access: str, permission: str | None) -> Guard:
        level = levels.get(permission, "unknown") if permission else None
        return Guard(access=access, permission=permission, level=level)

    found = []
    for element in application:
        kind = element.tag
        if kind not in _KINDS:
            continue
        exported = _attr(element, "exported")
        if exported is None:
            # Before API 31 an intent filter implied export; old providers were public.
            if kind == "provider":
                is_exported = target is not None and target < 17
            else:
                is_exported = element.find("intent-filter") is not None
        else:
            is_exported = exported == "true"
        permission = _attr(element, "permission") or default_permission
        if kind == "provider":
            guards = [
                guard("read", _attr(element, "readPermission") or permission),
                guard("write", _attr(element, "writePermission") or permission),
            ]
        else:
            guards = [guard("call", permission)]
        found.append(
            (
                Component(
                    kind=kind,
                    name=_qualify(_attr(element, "name") or "", package),
                    enabled=_attr(element, "enabled") != "false",
                    guards=guards,
                    actions=[
                        _attr(a, "name") or "" for a in element.findall("intent-filter/action")
                    ],
                    authorities=_attr(element, "authorities"),
                ),
                is_exported,
            )
        )
    return found
