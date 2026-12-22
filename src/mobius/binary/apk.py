"""APK analysis. Members are parsed in memory, so archive paths never touch the filesystem."""

import re
import zipfile
from pathlib import Path

from mobius.binary.jni import bind, declared_natives
from mobius.binary.models import ApkReport, NativeReport
from mobius.binary.native import analyze_native
from mobius.core.archive import DEX_MEMBER, read_members
from mobius.core.bundle import merged_apk

_LIBRARY = re.compile(r"lib/[^/]+/[^/]+\.so")


def analyze_apk(path: Path) -> ApkReport:
    libraries: list[NativeReport] = []
    natives: list[tuple[str, str, str]] = []
    errors: list[str] = []
    with merged_apk(path) as source, zipfile.ZipFile(source) as apk:
        # A damaged member should not hide the results for the others.
        for name, data in read_members(apk, _LIBRARY, errors):
            try:
                libraries.extend(analyze_native(data, name))
            except Exception as error:
                errors.append(f"{name}: {error}")
        for name, data in read_members(apk, DEX_MEMBER, errors):
            try:
                natives.extend(declared_natives(data))
            except Exception as error:
                errors.append(f"{name}: {error}")
    return ApkReport(
        name=path.name,
        native_libraries=libraries,
        native_methods=bind(natives, libraries),
        errors=errors,
    )
