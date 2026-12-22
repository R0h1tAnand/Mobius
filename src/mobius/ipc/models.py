"""Results of attack surface analysis."""

from pydantic import BaseModel


class Guard(BaseModel):
    """A permission protecting one direction of access to a component."""

    access: str
    permission: str | None
    level: str | None

    @property
    def open(self) -> bool:
        """Whether an arbitrary installed app can pass this guard."""
        return self.level in (None, "normal", "dangerous")


class Component(BaseModel):
    kind: str
    name: str
    enabled: bool
    guards: list[Guard]
    actions: list[str]
    authorities: str | None = None
    deep_links: list[str] = []


class BinderClass(BaseModel):
    """A class that handles Binder transactions, with what its hierarchy checks."""

    name: str
    interfaces: list[str]
    implementations: list[str]
    parcel_reads: list[str]
    permission_checks: list[str]
    identity_reads: list[str]


class SurfaceReport(BaseModel):
    name: str
    package: str | None
    exported: list[Component]
    binders: list[BinderClass]
    errors: list[str]
