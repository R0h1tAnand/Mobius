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
