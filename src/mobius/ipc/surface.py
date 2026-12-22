"""Attack surface of an APK."""

import re
import zipfile
from pathlib import Path

from mobius.core.bundle import merged_apk
from mobius.core.archive import DEX_MEMBER, read_members
from mobius.ipc.binder import ClassInfo, binder_classes, load_classes
from mobius.ipc.manifest import exported_components, parse_manifest
from mobius.ipc.models import Component, SurfaceReport

_MANIFEST = re.compile(r"AndroidManifest\.xml")


def analyze_surface(path: Path) -> SurfaceReport:
    package = None
    exported: list[Component] = []
    classes: dict[str, ClassInfo] = {}
    errors: list[str] = []
    with merged_apk(path) as source, zipfile.ZipFile(source) as apk:
        manifests = list(read_members(apk, _MANIFEST, errors))
        if not manifests:
            errors.append("AndroidManifest.xml: not found")
        for name, data in manifests:
            try:
                root = parse_manifest(data)
                package = root.get("package")
                exported = exported_components(root)
            except Exception as error:
                errors.append(f"{name}: {error}")
        for name, data in read_members(apk, DEX_MEMBER, errors):
            try:
                classes.update(load_classes(data))
            except Exception as error:
                errors.append(f"{name}: {error}")
    return SurfaceReport(
        name=path.name,
        package=package,
        exported=exported,
        binders=binder_classes(classes),
        errors=errors,
    )
