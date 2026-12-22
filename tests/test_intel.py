import json
from pathlib import Path

import pytest

from mobius.intel.android import bulletin_url, parse_bulletin
from mobius.intel.apple import latest_releases, parse_csaf
from mobius.intel.fetch import FetchError, fetch
from mobius.intel.store import Store

# Invented rows in the layout of a real bulletin.
BULLETIN = b"""
<h3>System</h3>
<table>
  <tr><th>CVE</th><th>References</th><th>Type</th><th>Severity</th>
      <th>Updated AOSP versions</th></tr>
  <tr><td>CVE-2000-0001</td><td>A-1</td><td>EoP</td><td>High</td><td>16, 17</td></tr>
</table>
<h3>Vendor components</h3>
<table>
  <tr><th>CVE</th><th>References</th><th></th><th>Severity</th><th>Subcomponent</th></tr>
  <tr><td>CVE-2000-0002</td><td>A-2</td><td></td><td>Critical</td><td>GPU</td></tr>
</table>
<table><tr><th>Subcomponent</th><th>CVE</th></tr><tr><td>x</td><td>CVE-2000-0003</td></tr></table>
"""


def test_parses_bulletin_tables_with_a_severity() -> None:
    first, second = parse_bulletin(BULLETIN, "2026-12")
    assert (first.cve, first.component, first.kind, first.detail) == (
        "CVE-2000-0001",
        "System",
        "EoP",
        "AOSP 16, 17",
    )
    assert second.component == "Vendor components: GPU"


def test_bulletin_url_changed_layout_in_2026() -> None:
    assert bulletin_url("2026-01").endswith("/bulletin/2026/2026-01-01")
    assert bulletin_url("2025-12").endswith("/bulletin/2025-12-01")
    with pytest.raises(ValueError):
        bulletin_url("2026-13")


def test_parses_apple_index_and_csaf() -> None:
    index = b"""<table><tr><td><a href="https://support.apple.com/en-us/000002">b</a></td></tr>
    <tr><td><a href="https://support.apple.com/en-us/000001">a</a></td></tr></table>"""
    assert latest_releases(index, 1) == ["000002"]
    csaf = {
        "document": {"title": "About the security content of iOS 1.0"},
        "vulnerabilities": [
            {
                "cve": "CVE-2000-0004",
                "title": "WebKit",
                "notes": [{"title": "Impact", "text": "bad"}],
            }
        ],
    }
    (advisory,) = parse_csaf(json.dumps(csaf).encode(), "000002")
    assert (advisory.release, advisory.component, advisory.detail) == ("iOS 1.0", "WebKit", "bad")


def test_store_is_idempotent_and_searchable(tmp_path: Path) -> None:
    store = Store(tmp_path / "db" / "mobius.db")
    advisories = parse_bulletin(BULLETIN, "2026-12")
    store.add(advisories)
    store.add(advisories)
    assert len(store.search()) == 2
    assert [a.cve for a in store.search(component="gpu")] == ["CVE-2000-0002"]
    assert [a.cve for a in store.search(cve="cve-2000-0001")] == ["CVE-2000-0001"]
    assert store.search(component="%") == []


@pytest.mark.parametrize("url", ["http://source.android.com/x", "https://example.com/x"])
def test_fetch_refuses_other_hosts_and_schemes(url: str) -> None:
    with pytest.raises(FetchError):
        fetch(url)
