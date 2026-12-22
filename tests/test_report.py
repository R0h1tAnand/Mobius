from pathlib import Path

from mobius.fuzz.triage import Bucket, TriageReport
from mobius.intel.models import Advisory
from mobius.report.render import render


def test_report_has_reproducer_and_escapes_untrusted_text(
    tmp_path: Path, elf_library: bytes
) -> None:
    binary = tmp_path / "lib.so"
    binary.write_bytes(elf_library)
    testcase = tmp_path / "crash-1"
    testcase.write_bytes(b"TLV1\x02\x00")
    triage = TriageReport(
        buckets=[
            Bucket(
                signature="s",
                error="<script>overflow",
                frames=["f ```evil\x1b"],
                testcases=["a", "b"],
                minimised=str(testcase),
            )
        ],
        not_reproduced=[],
    )
    advisory = Advisory(
        cve="CVE-2000-0001",
        source="android",
        release="2026-12",
        component="System",
        url="https://source.android.com/x",
    )
    text = render(triage, binary, [advisory])
    assert "echo 544c56310200 | xxd -r -p > testcase" in text
    assert "[CVE-2000-0001](https://source.android.com/x)" in text
    assert "\\<script\\>overflow" in text
    assert "f '''evil " in text
    assert "\x1b" not in text
    assert "\n\n## Related advisories\n" in text
    assert "\n\n## Crashes\n" in text
