"""Android Security Bulletins, read from their HTML tables."""

import re

from lxml import html

from mobius.intel.models import Advisory

_MONTH = re.compile(r"(20\d\d)-(0[1-9]|1[0-2])")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def bulletin_url(month: str) -> str:
    match = _MONTH.fullmatch(month)
    if not match:
        raise ValueError(f"expected a month such as 2026-12, got {month!r}")
    year = match.group(1)
    # Bulletins moved into per-year directories in 2026.
    folder = f"{year}/" if int(year) >= 2026 else ""
    return f"https://source.android.com/docs/security/bulletin/{folder}{month}-01"


def _text(element: html.HtmlElement) -> str:
    return " ".join(str(element.text_content()).split())


def parse_bulletin(page: bytes, month: str) -> list[Advisory]:
    """Rows of every table that has both a CVE and a Severity column."""
    url = bulletin_url(month)
    component = ""
    advisories = []
    for element in html.fromstring(page).iter("h2", "h3", "table"):
        if element.tag != "table":
            component = _text(element)
            continue
        rows = element.findall(".//tr")
        if not rows:
            continue
        header = [_text(cell) for cell in rows[0]]
        if "CVE" not in header or "Severity" not in header:
            continue
        for row in rows[1:]:
            cells = dict(zip(header, map(_text, row), strict=False))
            match = _CVE.search(cells.get("CVE", ""))
            if not match:
                continue
            subcomponent = cells.get("Subcomponent")
            versions = cells.get("Updated AOSP versions")
            advisories.append(
                Advisory(
                    cve=match.group(),
                    source="android",
                    release=month,
                    component=f"{component}: {subcomponent}" if subcomponent else component,
                    severity=cells.get("Severity") or None,
                    kind=cells.get("Type") or None,
                    detail=f"AOSP {versions}" if versions else None,
                    url=url,
                )
            )
    return advisories
