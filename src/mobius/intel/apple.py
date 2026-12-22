"""Apple security releases, which are published as CSAF JSON."""

import json
import re

from lxml import html

from mobius.intel.models import Advisory

INDEX_URL = "https://support.apple.com/en-us/100100"
_RELEASE = re.compile(r"https://support\.apple\.com/en-us/(\d{6})")
_CSAF = "https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/"


def csaf_url(release: str) -> str:
    return f"{_CSAF}{release}.json"


def latest_releases(index: bytes, limit: int) -> list[str]:
    """Release article numbers from the index table, newest first."""
    found: list[str] = []
    tables = html.fromstring(index).iter("table")
    for link in (a for table in tables for a in table.iter("a")):
        match = _RELEASE.fullmatch(link.get("href", ""))
        if match and match.group(1) not in found:
            found.append(match.group(1))
    return found[:limit]


def parse_csaf(data: bytes, release: str) -> list[Advisory]:
    document = json.loads(data)
    title = document["document"]["title"].removeprefix("About the security content of ")
    advisories = []
    for item in document.get("vulnerabilities", []):
        if "cve" not in item:
            continue
        notes = {n.get("title"): n.get("text") for n in item.get("notes", [])}
        advisories.append(
            Advisory(
                cve=item["cve"],
                source="apple",
                release=title,
                component=item.get("title", ""),
                detail=notes.get("Impact"),
                url=f"https://support.apple.com/en-us/{release}",
            )
        )
    return advisories
