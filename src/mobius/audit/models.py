"""One finding, whatever produced it."""

from pydantic import BaseModel


class Finding(BaseModel):
    rule: str
    severity: str  # high, medium, low or info
    title: str
    detail: str
    location: str

    @property
    def key(self) -> tuple[str, str, str]:
        """What makes it the same finding in another version of the app."""
        return self.rule, self.location, self.detail
