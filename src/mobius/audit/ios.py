"""Static checks on an IPA: Info.plist, provisioning and the main executable."""

import plistlib
import re
import zipfile
from pathlib import Path
from typing import Any

import lief

from mobius.audit.models import Finding
from mobius.audit.secrets import scan_secrets
from mobius.core.archive import read_members

lief.logging.disable()

INFO = re.compile(r"Payload/[^/]+\.app/Info\.plist")
_PROVISION = re.compile(r"Payload/[^/]+\.app/embedded\.mobileprovision")


def _finding(rule: str, severity: str, title: str, detail: str, location: str) -> Finding:
    return Finding(rule=rule, severity=severity, title=title, detail=detail, location=location)


def check_info(info: dict[str, Any]) -> tuple[list[Finding], list[str]]:
    """Findings, and the URL schemes any web page or app can open."""
    where = "Info.plist"
    found = []
    transport = info.get("NSAppTransportSecurity") or {}
    if transport.get("NSAllowsArbitraryLoads"):
        found.append(
            _finding(
                "ios-arbitrary-loads",
                "medium",
                "App Transport Security is off",
                "NSAllowsArbitraryLoads is true.",
                where,
            )
        )
    for domain, rules in (transport.get("NSExceptionDomains") or {}).items():
        if rules.get("NSExceptionAllowsInsecureHTTPLoads"):
            found.append(
                _finding("ios-insecure-domain", "low", "Plain HTTP allowed", str(domain), where)
            )
    if info.get("UIFileSharingEnabled"):
        found.append(
            _finding(
                "ios-file-sharing",
                "low",
                "Documents are shared with a connected computer",
                "UIFileSharingEnabled is true.",
                where,
            )
        )
    schemes = [
        f"{scheme}://"
        for entry in info.get("CFBundleURLTypes") or []
        for scheme in entry.get("CFBundleURLSchemes") or []
    ]
    return found, schemes


def check_provisioning(data: bytes) -> list[Finding]:
    # The plist sits unencrypted inside a signature envelope.
    start, end = data.find(b"<?xml"), data.find(b"</plist>")
    if start < 0 or end < 0:
        return []
    profile = plistlib.loads(data[start : end + len(b"</plist>")])
    if not (profile.get("Entitlements") or {}).get("get-task-allow"):
        return []
    return [
        _finding(
            "ios-debuggable",
            "high",
            "App can be debugged",
            "get-task-allow is true.",
            "embedded.mobileprovision",
        )
    ]


def check_executable(data: bytes, name: str) -> list[Finding]:
    parsed = lief.MachO.parse(list(data))
    if parsed is None:
        raise ValueError(f"{name}: not a readable Mach-O file")
    found = []
    binary = parsed.at(0)
    if binary is None:
        raise ValueError(f"{name}: holds no architecture")
    imports = {str(s.name) for s in binary.imported_symbols}
    checks = [
        ("ios-no-pie", "medium", "Not position independent", not binary.is_pie),
        (
            "ios-no-canary",
            "medium",
            "No stack canaries",
            "___stack_chk_fail" not in imports,
        ),
        ("ios-no-arc", "low", "Built without ARC", "_objc_release" not in imports),
    ]
    for rule, severity, title, failed in checks:
        if failed:
            found.append(_finding(rule, severity, title, str(binary.header.cpu_type), name))
    encryption = binary.encryption_info if binary.has_encryption_info else None
    if encryption is not None and encryption.crypt_id:
        found.append(
            _finding(
                "ios-encrypted",
                "info",
                "Executable is FairPlay encrypted",
                "Decrypt it first; code checks and secrets in it are unreliable.",
                name,
            )
        )
    for symbol in sorted(imports & {"_strcpy", "_strcat", "_sprintf", "_gets", "_system"}):
        found.append(_finding("ios-risky-import", "low", "Risky import", symbol, name))
    return found


def scan_ipa(
    path: Path, errors: list[str], reveal: bool = False
) -> tuple[str | None, list[Finding], list[str], list[str]]:
    """Bundle identifier, findings, URLs mentioned and URL schemes."""
    findings: list[Finding] = []
    identifier = None
    schemes: list[str] = []
    with zipfile.ZipFile(path) as ipa:
        for name, data in read_members(ipa, INFO, errors):
            try:
                info = plistlib.loads(data)
                identifier = info.get("CFBundleIdentifier")
                found, schemes = check_info(info)
                findings += found
                executable = name.rsplit("/", 1)[0] + "/" + str(info["CFBundleExecutable"])
                findings += check_executable(ipa.read(executable), executable)
            except Exception as error:
                errors.append(f"{name}: {error}")
        for name, data in read_members(ipa, _PROVISION, errors):
            try:
                findings += check_provisioning(data)
            except Exception as error:
                errors.append(f"{name}: {error}")
        secrets, urls = scan_secrets(ipa, errors, reveal)
    return identifier, findings + secrets, urls, schemes
