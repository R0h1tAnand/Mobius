"""Credentials and endpoints left in code, script bundles and assets."""

import re
import zipfile
from collections.abc import Iterator

from mobius.audit.models import Finding
from mobius.core.archive import read_members

# Code, React Native and Flutter bundles, resources and configuration files.
SEARCHED = re.compile(
    r"classes\d*\.dex|resources\.arsc|lib/[^/]+/libapp\.so|"
    r"(assets|res/raw|Payload/[^/]+\.app)/.*(\.(js|json|bundle|xml|properties|env|txt|plist)|bundle)|"
    r"Payload/[^/]+\.app/[^/.]+"
)
_RULES = {
    "aws-access-key": ("high", rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key": (
        "high",
        rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]{64,}?-----END",
    ),
    "stripe-secret-key": ("high", rb"\b[sr]k_live_[0-9a-zA-Z]{24,}\b"),
    "github-token": ("high", rb"\bgh[pousr]_[0-9a-zA-Z]{36}\b"),
    "slack-token": ("high", rb"\bxox[abprs]-[0-9a-zA-Z-]{20,}"),
    "google-api-key": ("medium", rb"\bAIza[0-9A-Za-z_-]{35}\b"),
    "json-web-token": ("medium", rb"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    "firebase-database": (
        "low",
        rb"https://[\w-]+\.firebaseio\.com|https://[\w-]+\.firebasedatabase\.app",
    ),
}
_PATTERNS = {rule: (severity, re.compile(p)) for rule, (severity, p) in _RULES.items()}
_URL = re.compile(rb"\bhttps?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?[A-Za-z0-9/_.-]*")
# Namespaces and documentation links that every app carries.
_NOISE = re.compile(
    r"//(?:[\w-]+\.)*(?:w3\.org|android\.com|apache\.org|xmlpull\.org|xml\.org|apple\.com|"
    r"adobe\.com|github\.com|google\.com/(?:apk|apps)|example\.(?:com|org)|mozilla\.org)"
)
_PER_RULE = 50


def mask(value: str) -> str:
    """Enough to recognise a secret, not enough to use it."""
    return f"{value[:6]}...{value[-4:]}" if len(value) > 14 else f"{value[:4]}..."


def scan_secrets(
    archive: zipfile.ZipFile, errors: list[str], reveal: bool = False
) -> tuple[list[Finding], list[str]]:
    """Findings, and the URLs the app mentions."""
    found: dict[tuple[str, str], Finding] = {}
    counts: dict[str, int] = {}
    urls: set[str] = set()
    for name, data in _members(archive, errors):
        for rule, (severity, pattern) in _PATTERNS.items():
            for match in pattern.finditer(data):
                value = match.group().decode("utf-8", "replace")
                if (rule, value) in found or counts.get(rule, 0) >= _PER_RULE:
                    continue
                counts[rule] = counts.get(rule, 0) + 1
                found[rule, value] = Finding(
                    rule=rule,
                    severity=severity,
                    title=rule.replace("-", " ").capitalize(),
                    # A database address is not a credential; showing it is the point.
                    detail=value if reveal or rule == "firebase-database" else mask(value),
                    location=name,
                )
        urls.update(m.group().decode("ascii", "replace") for m in _URL.finditer(data))
    return list(found.values()), sorted(u for u in urls if not _NOISE.search(u))[:2000]


def _members(archive: zipfile.ZipFile, errors: list[str]) -> Iterator[tuple[str, bytes]]:
    yield from read_members(archive, SEARCHED, errors)
