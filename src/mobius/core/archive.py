"""Reading APK members without extracting them to disk."""

import re
import zipfile
from collections.abc import Iterator

MAX_MEMBER_BYTES = 512 * 1024 * 1024

DEX_MEMBER = re.compile(r"classes\d*\.dex")


def read_members(
    apk: zipfile.ZipFile, pattern: re.Pattern[str], errors: list[str]
) -> Iterator[tuple[str, bytes]]:
    """Yield the members matching pattern, recording those that cannot be read."""
    for info in apk.infolist():
        if not pattern.fullmatch(info.filename):
            continue
        if info.file_size > MAX_MEMBER_BYTES:
            errors.append(f"{info.filename}: skipped, larger than {MAX_MEMBER_BYTES} bytes")
            continue
        try:
            data = apk.read(info)
        except Exception as error:
            errors.append(f"{info.filename}: {error}")
            continue
        yield info.filename, data
