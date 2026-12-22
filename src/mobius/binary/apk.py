"""APK analysis. Members are parsed in memory, so archive paths never touch the filesystem."""

import re
import zipfile
from pathlib import Path

from mobius.binary.jni import bind, declared_natives
from mobius.binary.models import ApkReport, NativeReport
from mobius.binary.native import analyze_native

MAX_MEMBER_BYTES = 512 * 1024 * 1024

_LIBRARY = re.compile(r"lib/[^/]+/[^/]+\.so")
_DEX = re.compile(r"classes\d*\.dex")


def analyze_apk(path: Path) -> ApkReport:
    libraries: list[NativeReport] = []
    natives: list[tuple[str, str, str]] = []
    errors: list[str] = []
    with zipfile.ZipFile(path) as apk:
        for info in apk.infolist():
            is_library = _LIBRARY.fullmatch(info.filename)
            if not (is_library or _DEX.fullmatch(info.filename)):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                errors.append(f"{info.filename}: skipped, larger than {MAX_MEMBER_BYTES} bytes")
                continue
            # A damaged member should not hide the results for the others.
            try:
                data = apk.read(info)
                if is_library:
                    libraries.extend(analyze_native(data, info.filename))
                else:
                    natives.extend(declared_natives(data))
            except Exception as error:
                errors.append(f"{info.filename}: {error}")
    return ApkReport(
        name=path.name,
        native_libraries=libraries,
        native_methods=bind(natives, libraries),
        errors=errors,
    )
