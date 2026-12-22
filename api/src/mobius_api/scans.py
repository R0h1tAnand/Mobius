"""Stored analysis results, one JSON file per APK, named by its SHA-256."""

import re
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel

from mobius.audit.models import Finding
from mobius.binary.models import ApkReport
from mobius.ipc.models import SurfaceReport
from mobius.reach.models import ReachReport

_ID = re.compile(r"[0-9a-f]{64}")


class Scan(BaseModel):
    id: str
    name: str
    size: int
    created: datetime
    binary: ApkReport
    surface: SurfaceReport
    reach: ReachReport | None = None  # Scans saved before paths were traced.
    platform: str = "android"
    package: str | None = None
    findings: list[Finding] = []
    urls: list[str] = []


class ScanSummary(BaseModel):
    id: str
    name: str
    size: int
    created: datetime
    package: str | None
    platform: str
    findings: int
    high_findings: int
    components: int
    open_components: int
    binders: int
    unchecked_binders: int
    libraries: int
    risky_imports: int
    open_paths: int  # Another app can trigger these alone.
    tap_paths: int


def summarise(scan: Scan) -> ScanSummary:
    return ScanSummary(
        id=scan.id,
        name=scan.name,
        size=scan.size,
        created=scan.created,
        package=scan.package or scan.surface.package,
        platform=scan.platform,
        findings=len(scan.findings),
        high_findings=sum(f.severity == "high" for f in scan.findings),
        components=len(scan.surface.exported),
        binders=len(scan.surface.binders),
        open_components=sum(any(g.open for g in c.guards) for c in scan.surface.exported),
        unchecked_binders=sum(
            not (b.permission_checks or b.identity_reads) for b in scan.surface.binders
        ),
        libraries=len(scan.binary.native_libraries),
        open_paths=sum(p.open and not p.needs_tap for p in scan.reach.paths) if scan.reach else 0,
        tap_paths=sum(p.open and p.needs_tap for p in scan.reach.paths) if scan.reach else 0,
        risky_imports=sum(len(n.risky_imports) for n in scan.binary.native_libraries),
    )


class ScanStore:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _path(self, scan_id: str) -> Path | None:
        # The id comes from a URL: anything but a digest could name another file.
        return self.directory / f"{scan_id}.json" if _ID.fullmatch(scan_id) else None

    def save(self, scan: Scan) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{scan.id}.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_text(scan.model_dump_json())
        temporary.replace(path)

    def get(self, scan_id: str) -> Scan | None:
        path = self._path(scan_id)
        if path is None or not path.is_file():
            return None
        return Scan.model_validate_json(path.read_bytes())

    def delete(self, scan_id: str) -> bool:
        path = self._path(scan_id)
        if path is None or not path.is_file():
            return False
        path.unlink()
        return True

    def list(self) -> list[ScanSummary]:
        scans = (self.get(p.stem) for p in self.directory.glob("*.json"))
        return sorted(
            (summarise(s) for s in scans if s is not None), key=lambda s: s.created, reverse=True
        )
