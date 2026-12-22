"""Downloading vendor pages."""

from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

_HOSTS = {"source.android.com", "support.apple.com"}
_MAX_BYTES = 20 * 1024 * 1024


class FetchError(RuntimeError):
    pass


def fetch(url: str) -> bytes:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in _HOSTS:
        raise FetchError(f"refusing to fetch {url}")
    try:
        with urlopen(Request(url, headers={"User-Agent": "mobius"}), timeout=30) as response:
            data: bytes = response.read(_MAX_BYTES + 1)
    except (URLError, TimeoutError) as error:
        raise FetchError(f"{url}: {error}") from error
    if len(data) > _MAX_BYTES:
        raise FetchError(f"{url}: response is larger than {_MAX_BYTES} bytes")
    return data
