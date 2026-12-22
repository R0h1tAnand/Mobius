import json
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from mobius.audit.compare import compare
from mobius.audit.scan import scan_app
from mobius.cli import app

FIXTURES = Path(__file__).parent / "fixtures"
# Assembled here so that the repository holds nothing shaped like a real credential.
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def make_apk(path: Path, **members: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.write(FIXTURES / "AndroidManifest.bin.xml", "AndroidManifest.xml")
        archive.write(FIXTURES / "bridge.dex", "classes.dex")
        for name, content in members.items():
            archive.writestr(f"assets/{name}.json", content)
    return path


def test_finds_and_masks_secrets_and_urls(tmp_path: Path) -> None:
    apk = make_apk(tmp_path / "a.apk", config=f'{{"k":"{KEY}","u":"https://api.acme.io/v1"}}')
    scan = scan_app(apk)
    (secret,) = [f for f in scan.findings if f.rule == "aws-access-key"]
    assert secret.detail == "AKIAAB...MNOP"
    assert KEY not in scan.model_dump_json()
    assert "https://api.acme.io/v1" in scan.urls
    assert KEY in scan_app(apk, reveal=True).model_dump_json()


def test_compare_reports_what_a_version_added(tmp_path: Path) -> None:
    old = scan_app(make_apk(tmp_path / "old.apk"))
    new = scan_app(make_apk(tmp_path / "new.apk", config=KEY))
    result = compare(old, new)
    assert [f.rule for f in result.new_findings] == ["aws-access-key"]
    assert result.fixed_findings == []


def test_scan_writes_sarif_and_fails_the_build(tmp_path: Path) -> None:
    apk = make_apk(tmp_path / "a.apk", config=KEY)
    out = tmp_path / "out.sarif"
    result = CliRunner().invoke(app, ["scan", str(apk), "--sarif", str(out), "--fail-on", "high"])
    assert result.exit_code == 1
    (run,) = json.loads(out.read_text())["runs"]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} >= {
        r["ruleId"] for r in run["results"]
    }
    assert any(r["ruleId"] == "aws-access-key" and r["level"] == "error" for r in run["results"])
