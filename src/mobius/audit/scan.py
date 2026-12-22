"""Everything that can be learned about an app without running it."""

import re
import zipfile
from pathlib import Path

from pydantic import BaseModel

from mobius.audit.ios import INFO, scan_ipa
from mobius.audit.manifest import check_manifest
from mobius.audit.models import Finding
from mobius.audit.secrets import scan_secrets
from mobius.core.archive import read_members
from mobius.core.bundle import merged_apk
from mobius.ipc.manifest import exported_components, parse_manifest
from mobius.reach.analyze import analyze_reach
from mobius.reach.models import ReachReport

_MANIFEST = re.compile(r"AndroidManifest\.xml")
_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


class AppScan(BaseModel):
    name: str
    platform: str  # android or ios
    package: str | None
    findings: list[Finding]
    urls: list[str]
    exported: list[str]
    reach: ReachReport | None
    errors: list[str]


def path_findings(reach: ReachReport) -> list[Finding]:
    labels = {node.id: node.label for node in reach.nodes}
    found = []
    for path in reach.paths:
        who = "any app" if path.source == "app" else f"the {path.source} bridge"
        tap = ", after a tap" if path.needs_tap else ""
        direct = path.open and not path.needs_tap or path.source != "app"
        found.append(
            Finding(
                rule=f"reach/{path.category.replace(' ', '-')}",
                severity="info" if path.fixed else path.severity if direct else "low",
                title=f"{path.category.capitalize()} reachable from {who}{tap}"
                + (", with a fixed argument" if path.fixed else ""),
                detail=" -> ".join(labels[s.node] for s in path.steps),
                location=path.component,
            )
        )
    return found


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_ORDER[f.severity], f.rule, f.location))


def scan_app(path: Path, reveal: bool = False) -> AppScan:
    """Scan an IPA, or anything that holds an Android app."""
    if not path.is_dir():
        with zipfile.ZipFile(path) as archive:
            if any(INFO.fullmatch(n) for n in archive.namelist()):
                return _scan_ios(path, reveal)
    return _scan_android(path, reveal)


def _scan_ios(path: Path, reveal: bool) -> AppScan:
    errors: list[str] = []
    identifier, findings, urls, schemes = scan_ipa(path, errors, reveal)
    return AppScan(
        name=path.name,
        platform="ios",
        package=identifier,
        findings=sort_findings(findings),
        urls=urls,
        exported=schemes,
        reach=None,
        errors=errors,
    )


def _scan_android(path: Path, reveal: bool) -> AppScan:
    errors: list[str] = []
    findings: list[Finding] = []
    package, exported = None, []
    with merged_apk(path) as source:
        with zipfile.ZipFile(source) as apk:
            for _, data in read_members(apk, _MANIFEST, errors):
                try:
                    root = parse_manifest(data)
                    package = root.get("package")
                    findings += check_manifest(root)
                    exported = [c.name for c in exported_components(root) if c.enabled]
                except Exception as error:
                    errors.append(f"AndroidManifest.xml: {error}")
            secrets, urls = scan_secrets(apk, errors, reveal)
        reach = analyze_reach(source)
    findings += secrets + path_findings(reach)
    return AppScan(
        name=path.name,
        platform="android",
        package=package,
        findings=sort_findings(findings),
        urls=urls,
        exported=exported,
        reach=reach,
        errors=errors + reach.errors,
    )
