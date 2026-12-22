"""A published vulnerability as a vendor describes it."""

from pydantic import BaseModel


class Advisory(BaseModel):
    cve: str
    source: str
    release: str
    component: str
    severity: str | None = None
    kind: str | None = None
    detail: str | None = None
    url: str
