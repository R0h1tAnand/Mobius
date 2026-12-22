"""What a new version of an app added or removed."""

from pydantic import BaseModel

from mobius.audit.models import Finding
from mobius.audit.scan import AppScan, sort_findings


class Comparison(BaseModel):
    new_findings: list[Finding]
    fixed_findings: list[Finding]
    newly_exported: list[str]
    no_longer_exported: list[str]
    new_urls: list[str]


def compare(old: AppScan, new: AppScan) -> Comparison:
    before = {f.key for f in old.findings}
    after = {f.key for f in new.findings}
    return Comparison(
        new_findings=sort_findings([f for f in new.findings if f.key not in before]),
        fixed_findings=sort_findings([f for f in old.findings if f.key not in after]),
        newly_exported=sorted(set(new.exported) - set(old.exported)),
        no_longer_exported=sorted(set(old.exported) - set(new.exported)),
        new_urls=sorted(set(new.urls) - set(old.urls)),
    )
