"""What to trace, parsed from command line specifications."""

from pydantic import BaseModel


class JavaHook(BaseModel):
    className: str
    method: str | None


class NativeHook(BaseModel):
    library: str
    symbol: str


class TraceConfig(BaseModel):
    java: list[JavaHook] = []
    native: list[NativeHook] = []
    permissions: bool = False


def parse_java(spec: str) -> JavaHook:
    """Parse `com.example.Class` or `com.example.Class#method`."""
    class_name, separator, method = spec.partition("#")
    if not class_name or (separator and not method):
        raise ValueError(f"expected Class or Class#method, got {spec!r}")
    return JavaHook(className=class_name, method=method or None)


def parse_native(spec: str) -> NativeHook:
    """Parse `libname.so!export`."""
    library, _, symbol = spec.partition("!")
    if not library or not symbol:
        raise ValueError(f"expected library.so!symbol, got {spec!r}")
    return NativeHook(library=library, symbol=symbol)
