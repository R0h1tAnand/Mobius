"""Present a split app (XAPK, APKS, APKM or a folder of APKs) as one APK."""

import io
import re
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from mobius.core.archive import DEX_MEMBER, MAX_MEMBER_BYTES

_MANIFEST = "AndroidManifest.xml"
_LIBRARY = re.compile(r"lib/[^/]+/[^/]+\.so")
_KEPT = re.compile(r"(assets/.+|resources\.arsc)")


def _parts(path: Path) -> list[bytes]:
    if path.is_dir():
        return [p.read_bytes() for p in sorted(path.glob("*.apk"))]
    with zipfile.ZipFile(path) as bundle:
        names = bundle.namelist()
        if _MANIFEST in names:
            return []
        if "BundleConfig.pb" in names:
            raise zipfile.BadZipFile(
                "app bundles (.aab) are not supported; build APKs with bundletool first"
            )
        inner = [i for i in bundle.infolist() if i.filename.endswith(".apk")]
        if sum(i.file_size for i in inner) > MAX_MEMBER_BYTES * 2:
            raise zipfile.BadZipFile("the APKs inside are too large")
        return [bundle.read(i) for i in inner]


@contextmanager
def merged_apk(path: Path) -> Iterator[Path]:
    """Yield path unchanged for an APK, or a temporary APK holding every split's code."""
    parts = _parts(path)
    if not parts:
        if path.is_dir():
            raise zipfile.BadZipFile(f"{path} holds no .apk files")
        yield path
        return
    apks = [zipfile.ZipFile(io.BytesIO(data)) for data in parts]
    # The base APK is the one with code; configuration splits have libraries or resources.
    apks.sort(key=lambda a: "classes.dex" not in a.namelist())
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "merged.apk"
        with zipfile.ZipFile(target, "w") as out:
            seen: set[str] = set()
            dex = 0
            for apk in apks:
                for info in apk.infolist():
                    name = info.filename
                    if info.file_size > MAX_MEMBER_BYTES:
                        continue
                    if DEX_MEMBER.fullmatch(name):
                        dex += 1
                        name = f"classes{dex if dex > 1 else ''}.dex"
                    elif not (
                        name == _MANIFEST or _LIBRARY.fullmatch(name) or _KEPT.fullmatch(name)
                    ):
                        continue
                    if name not in seen:
                        seen.add(name)
                        out.writestr(name, apk.read(info))
        yield target
