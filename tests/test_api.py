import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mobius_api.app import app, workspace

FIXTURES = Path(__file__).parent / "fixtures"
OCTETS = {"content-type": "application/octet-stream"}


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    app.dependency_overrides[workspace] = lambda: tmp_path
    return TestClient(app, base_url="http://127.0.0.1")


@pytest.fixture
def apk(tmp_path: Path) -> bytes:
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(FIXTURES / "AndroidManifest.bin.xml", "AndroidManifest.xml")
        archive.write(FIXTURES / "binder.dex", "classes.dex")
    return path.read_bytes()


def test_upload_then_read_and_delete(client: TestClient, apk: bytes) -> None:
    created = client.post("/api/uploads?filename=../x/app.apk", content=apk, headers=OCTETS)
    assert created.status_code == 200, created.text
    summary = created.json()
    assert summary["name"] == "app.apk"
    assert summary["package"] == "com.example"
    assert summary["open_components"] == 3
    assert summary["open_paths"] == 0
    assert [s["id"] for s in client.get("/api/scans").json()] == [summary["id"]]
    scan = client.get(f"/api/scans/{summary['id']}").json()
    assert scan["surface"]["name"] == "app.apk"
    assert client.delete(f"/api/scans/{summary['id']}").status_code == 204
    assert client.get("/api/scans").json() == []


def test_rejects_non_apk_and_simple_cross_site_requests(client: TestClient, apk: bytes) -> None:
    url = "/api/uploads?filename=a.apk"
    assert client.post(url, content=b"junk", headers=OCTETS).status_code == 400
    plain = {"content-type": "text/plain"}
    assert client.post(url, content=apk, headers=plain).status_code == 415
    body = '{"source":"apple"}'
    assert client.post("/api/advisories/sync", content=body, headers=plain).status_code == 415


def test_rejects_other_hosts_and_odd_ids(client: TestClient) -> None:
    assert client.get("/api/scans", headers={"host": "evil.example"}).status_code == 400
    assert client.get("/api/scans/..%2f..%2fetc").status_code == 404
