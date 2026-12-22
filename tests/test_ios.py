"""fixtures/ios/binary is an arm64 Mach-O object built with stack protection:
clang -target arm64-apple-ios14 -fstack-protector-all -c main.c
"""

import plistlib
import zipfile
from pathlib import Path

from mobius.audit.scan import scan_app

BINARY = Path(__file__).parent / "fixtures" / "ios" / "binary"


def test_scans_an_ipa(tmp_path: Path) -> None:
    info = {
        "CFBundleIdentifier": "com.example.ios",
        "CFBundleExecutable": "Demo",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demo"]}],
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    }
    profile = plistlib.dumps({"Entitlements": {"get-task-allow": True}})
    ipa = tmp_path / "demo.ipa"
    with zipfile.ZipFile(ipa, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        archive.writestr("Payload/Demo.app/embedded.mobileprovision", b"0\x82" + profile)
        archive.write(BINARY, "Payload/Demo.app/Demo")
    scan = scan_app(ipa)
    assert (scan.platform, scan.package, scan.exported) == ("ios", "com.example.ios", ["demo://"])
    rules = {f.rule for f in scan.findings}
    assert {"ios-arbitrary-loads", "ios-debuggable", "ios-no-pie"} <= rules
    assert "ios-no-canary" not in rules
    assert scan.errors == []
