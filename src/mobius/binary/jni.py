"""Matching Java `native` methods to exported JNI symbols."""

from collections.abc import Iterable

from androguard.core.dex import DEX
from loguru import logger

from mobius.binary.models import NativeMethod, NativeReport

logger.disable("androguard")

_ACC_NATIVE = 0x100
_ESCAPES = {"_": "_1", ";": "_2", "[": "_3", "/": "_"}


def mangle(text: str) -> str:
    """Escape a class name, method name or signature as the JNI specification requires."""
    return "".join(
        _ESCAPES.get(c) or (c if c.isascii() and c.isalnum() else f"_0{ord(c):04x}") for c in text
    )


def symbol_names(class_name: str, method: str, descriptor: str) -> tuple[str, str]:
    """Return the short and overload-qualified symbol names for a method."""
    short = f"Java_{mangle(class_name[1:-1])}_{mangle(method)}"
    arguments = descriptor[1 : descriptor.index(")")].replace(" ", "")
    return short, f"{short}__{mangle(arguments)}"


def declared_natives(dex: bytes) -> list[tuple[str, str, str]]:
    return [
        (str(m.get_class_name()), str(m.get_name()), str(m.get_descriptor()))
        for c in DEX(dex).get_classes()
        for m in c.get_methods()
        if m.get_access_flags() & _ACC_NATIVE
    ]


def bind(
    natives: Iterable[tuple[str, str, str]], libraries: list[NativeReport]
) -> list[NativeMethod]:
    exporters: dict[str, set[str]] = {}
    for library in libraries:
        for symbol in library.exports:
            exporters.setdefault(symbol, set()).add(library.name)
    bound = []
    for class_name, method, descriptor in natives:
        found: set[str] = set()
        for symbol in symbol_names(class_name, method, descriptor):
            found |= exporters.get(symbol, set())
        bound.append(
            NativeMethod(
                class_name=class_name[1:-1].replace("/", "."),
                method=method,
                descriptor=descriptor,
                libraries=sorted(found),
            )
        )
    return bound
