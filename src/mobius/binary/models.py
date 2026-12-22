"""Results produced by binary analysis."""

from pydantic import BaseModel


class RiskyImport(BaseModel):
    symbol: str
    category: str


class Mitigations(BaseModel):
    """Exploit mitigations. None means the check does not apply to the format."""

    pie: bool
    stack_canary: bool
    nx: bool | None = None
    relro: str | None = None
    fortify: bool | None = None


class NativeReport(BaseModel):
    name: str
    format: str
    arch: str
    libraries: list[str]
    imports: list[str]
    exports: list[str]
    mitigations: Mitigations
    risky_imports: list[RiskyImport]


class NativeMethod(BaseModel):
    """A `native` method declared in DEX and the libraries that export its JNI symbol.

    An empty list means it is bound at runtime with RegisterNatives, or not implemented.
    """

    class_name: str
    method: str
    descriptor: str
    libraries: list[str]


class ApkReport(BaseModel):
    name: str
    native_libraries: list[NativeReport]
    native_methods: list[NativeMethod]
    errors: list[str]
