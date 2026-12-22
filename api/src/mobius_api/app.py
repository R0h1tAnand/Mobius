"""Routes. The dashboard reaches these through Next.js on the same machine."""

import hashlib
import os
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from mobius.audit.scan import scan_app
from mobius.binary.apk import analyze_apk
from mobius.binary.models import ApkReport
from mobius.intel.fetch import FetchError
from mobius.intel.models import Advisory
from mobius.intel.store import Store
from mobius.intel.sync import SyncResult, sync_android, sync_apple
from mobius.ipc.models import SurfaceReport
from mobius.ipc.surface import analyze_surface
from mobius_api.scans import Scan, ScanStore, ScanSummary, summarise

MAX_UPLOAD_BYTES = 1024 * 1024 * 1024

app = FastAPI(title="Mobius")
# Refusing other Host headers stops a web page from reaching the API by DNS rebinding.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


def workspace() -> Path:
    return Path(os.environ.get("MOBIUS_WORKSPACE", "workspace"))


def scan_store(root: Annotated[Path, Depends(workspace)]) -> ScanStore:
    return ScanStore(root / "scans")


def advisory_store(root: Annotated[Path, Depends(workspace)]) -> Store:
    return Store(root / "mobius.db")


Scans = Annotated[ScanStore, Depends(scan_store)]
Advisories = Annotated[Store, Depends(advisory_store)]


def require_type(expected: str):  # type: ignore[no-untyped-def]
    """Demand a content type a cross-site form cannot send, which forces a preflight."""

    def check(content_type: Annotated[str, Header()] = "") -> None:
        if content_type.split(";")[0].strip().lower() != expected:
            raise HTTPException(415, f"content type must be {expected}")

    return Depends(check)


def _analyse(path: Path, name: str, scan_id: str, size: int) -> Scan:
    result = scan_app(path)
    if result.platform == "android":
        binary, surface = analyze_apk(path), analyze_surface(path)
    else:
        binary = ApkReport(name=name, native_libraries=[], native_methods=[], errors=result.errors)
        surface = SurfaceReport(name=name, package=None, exported=[], binders=[], errors=[])
    # The reports name the temporary file; show the name the user uploaded.
    binary.name = surface.name = name
    return Scan(
        id=scan_id,
        name=name,
        size=size,
        created=datetime.now(UTC),
        binary=binary,
        surface=surface,
        reach=result.reach,
        platform=result.platform,
        package=result.package,
        findings=result.findings,
        urls=result.urls,
    )


@app.post("/api/uploads", dependencies=[require_type("application/octet-stream")])
async def upload(
    request: Request, scans: Scans, filename: Annotated[str, Query(max_length=200)]
) -> ScanSummary:
    name = "".join(c for c in Path(filename).name if c.isprintable()) or "upload.apk"
    digest = hashlib.sha256()
    size = 0
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "upload.apk"
        with path.open("wb") as file:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "the file is larger than 1 GiB")
                digest.update(chunk)
                file.write(chunk)
        if not zipfile.is_zipfile(path):
            raise HTTPException(400, "that file is not an APK, XAPK or IPA")
        try:
            scan = await run_in_threadpool(_analyse, path, name, digest.hexdigest(), size)
        except zipfile.BadZipFile as error:
            raise HTTPException(400, f"the file could not be read: {error}") from error
    scans.save(scan)
    return summarise(scan)


@app.get("/api/scans")
def list_scans(scans: Scans) -> list[ScanSummary]:
    return scans.list()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, scans: Scans) -> Scan:
    scan = scans.get(scan_id)
    if scan is None:
        raise HTTPException(404, "no such scan")
    return scan


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str, scans: Scans) -> None:
    if not scans.delete(scan_id):
        raise HTTPException(404, "no such scan")


class AdvisoryPage(BaseModel):
    total: int
    items: list[Advisory]
    components: list[str]


@app.get("/api/advisories")
def advisories(
    store: Advisories,
    cve: str | None = None,
    component: str | None = None,
    source: Literal["android", "apple"] | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> AdvisoryPage:
    everything = store.search()
    found = store.search(cve or None, component or None)
    if source:
        found = [a for a in found if a.source == source]
    return AdvisoryPage(
        total=len(found),
        items=found[:limit],
        components=sorted({a.component for a in everything if a.component}),
    )


class SyncRequest(BaseModel):
    source: Literal["android", "apple"]
    month: str | None = None
    limit: int = Field(5, ge=1, le=20)


@app.post("/api/advisories/sync", dependencies=[require_type("application/json")])
def sync(body: SyncRequest, store: Advisories) -> SyncResult:
    try:
        if body.source == "apple":
            return sync_apple(body.limit, store)
        return sync_android(body.month or "", store)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    except FetchError as error:
        raise HTTPException(502, str(error)) from error
