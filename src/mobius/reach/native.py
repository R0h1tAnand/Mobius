"""Call graph inside the app's native libraries."""

import re
from collections import defaultdict

from mobius.binary.image import ElfImage
from mobius.binary.native import UnsupportedBinary

# The order in which to pick a build: the same code is shipped for several CPUs.
_PREFERRED = ("arm64-v8a", "x86_64")
_LIBRARY = re.compile(r"lib/([^/]+)/([^/]+\.so)")


def choose_libraries(names: list[str]) -> tuple[list[str], list[str]]:
    """One build of each library to read, and the libraries that have none we can."""
    builds: dict[str, dict[str, str]] = defaultdict(dict)
    for name in names:
        if match := _LIBRARY.fullmatch(name):
            builds[match.group(2)][match.group(1)] = name
    chosen, skipped = [], []
    for library, by_abi in sorted(builds.items()):
        for abi in _PREFERRED:
            if abi in by_abi:
                chosen.append(by_abi[abi])
                break
        else:
            skipped.append(library)
    return chosen, skipped


class NativeLibrary:
    def __init__(self, data: bytes, path: str) -> None:
        self.name = path.rsplit("/", 1)[-1]
        self.image = ElfImage(data, path)

    def callees(self, function: str) -> list[tuple[str, bool]]:
        """(name, is_local) for everything a function calls."""
        if function in self.image.functions:
            start, size = self.image.functions[function]
        elif function.startswith("sub_"):
            start, size = int(function[4:], 16), 0
        else:
            return []
        found = []
        for target in self.image.calls(start, size or None):
            if isinstance(target, int):
                found.append((f"sub_{target:x}", True))
            else:
                found.append((target, target in self.image.functions))
        return found


__all__ = ["NativeLibrary", "UnsupportedBinary", "choose_libraries"]
