"""Fetching advisories from the vendors into the local database."""

from pydantic import BaseModel

from mobius.intel.android import bulletin_url, parse_bulletin
from mobius.intel.apple import INDEX_URL, csaf_url, latest_releases, parse_csaf
from mobius.intel.fetch import FetchError, fetch
from mobius.intel.store import Store


class SyncResult(BaseModel):
    stored: int = 0
    errors: list[str] = []


def sync_android(month: str, store: Store) -> SyncResult:
    """Raises ValueError for a bad month and FetchError if the page cannot be read."""
    advisories = parse_bulletin(fetch(bulletin_url(month)), month)
    if not advisories:
        raise FetchError("no advisories found, the page layout may have changed")
    store.add(advisories)
    return SyncResult(stored=len(advisories))


def sync_apple(limit: int, store: Store) -> SyncResult:
    releases = latest_releases(fetch(INDEX_URL), limit)
    if not releases:
        raise FetchError("no releases found, the page layout may have changed")
    result = SyncResult()
    for release in releases:
        try:
            advisories = parse_csaf(fetch(csaf_url(release)), release)
        except (FetchError, ValueError, KeyError) as error:
            result.errors.append(f"release {release}: {error}")
            continue
        store.add(advisories)
        result.stored += len(advisories)
    return result
