import shutil
import subprocess
from pathlib import Path

import pytest

from mobius.fuzz.build import BuildError, Engine, build, build_command
from mobius.fuzz.signature import parse_crash
from mobius.fuzz.target import HostTarget
from mobius.fuzz.triage import frames_from_symbolizer, triage

ROOT = Path(__file__).parents[1]

ASAN = """\
==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd at pc 0x55
WRITE of size 32 at 0x7ffd thread T0
    #0 0x55aa in __asan_memcpy (/tmp/fuzzer+0x1111) (BuildId: ab12)
    #1 0x55ab in read_name(unsigned char const*) /src/tlv.cpp:13:5
    #2 0x55ac in tlv_parse /src/tlv.cpp:38:28
    #3 0x55ad in LLVMFuzzerTestOneInput /src/fuzzer.cpp:7:5
    #4 0x55ae in main (/tmp/fuzzer+0x2222)

Address 0x7ffd is located in stack of thread T0
    #0 0x55af in other /src/other.cpp:1:1
"""


def test_signature_skips_runtime_frames_and_stops_at_the_harness() -> None:
    crash = parse_crash(ASAN)
    assert crash is not None
    assert crash.signature == (
        "stack-buffer-overflow | read_name(unsigned char const*) tlv.cpp:13"
        " | tlv_parse tlv.cpp:38 | LLVMFuzzerTestOneInput fuzzer.cpp:7"
    )
    assert len(crash.frames) == 3


def test_parses_unsymbolised_android_frames() -> None:
    crash = parse_crash(
        "==1==ERROR: AddressSanitizer: heap-use-after-free on 0x1\n"
        "    #0 0x7f00 in memcpy (/apex/libclang_rt.asan.so+0x9)\n"
        "    #1 0x5500  (/data/local/tmp/mobius/fuzzer+0x1a2b) (BuildId: cd)\n"
    )
    assert crash is not None
    assert [str(f) for f in crash.frames] == ["fuzzer+0x1a2b"]


def test_parses_undefined_behaviour() -> None:
    crash = parse_crash("a.cpp:3:9: runtime error: signed integer overflow\n")
    assert crash is not None
    assert crash.error == "signed integer overflow"


def test_symbolizer_output_keeps_inlined_frames_and_drops_runtime_ones() -> None:
    output = (
        "__asan_memcpy\n/llvm/compiler-rt/lib/asan/interceptors.cpp:63:3\n"
        "read_name\n/src/tlv.cpp:13:5\n"
        "tlv_parse\n/src/tlv.cpp:38:28\n\n"
    )
    assert [str(f) for f in frames_from_symbolizer(output)] == [
        "read_name tlv.cpp:13",
        "tlv_parse tlv.cpp:38",
    ]


def test_clean_output_is_not_a_crash() -> None:
    assert parse_crash("Executed input in 0 ms\n") is None


def test_android_builds_link_runtimes_statically(tmp_path: Path) -> None:
    with pytest.raises(BuildError):
        build_command([tmp_path / "a.cpp"], tmp_path / "a", Engine.AFL, ndk=tmp_path)
    with pytest.raises(BuildError):
        build_command([tmp_path / "a.cpp"], tmp_path / "a", Engine.LIBFUZZER, ndk=tmp_path)


@pytest.fixture
def tlv_fuzzer(tmp_path: Path) -> Path:
    if not shutil.which("clang++"):
        pytest.skip("clang++ is required")
    probe = tmp_path / "probe.cpp"
    probe.write_text('extern "C" int LLVMFuzzerTestOneInput(const unsigned char*, long){return 0;}')
    command = ["clang++", "-fsanitize=fuzzer,address", str(probe), "-o", str(tmp_path / "probe")]
    if subprocess.run(command, capture_output=True).returncode != 0:
        pytest.skip("libFuzzer runtime is not installed")
    sources = [ROOT / "targets/tlv/tlv.cpp", ROOT / "harnesses/tlv_fuzzer.cpp"]
    return build(sources, tmp_path / "tlv_fuzzer", Engine.LIBFUZZER)


def test_triage_separates_the_planted_bugs(tlv_fuzzer: Path, tmp_path: Path) -> None:
    crashes = tmp_path / "crashes"
    crashes.mkdir()
    overflow = b"TLV1\x01\x20" + b"A" * 32
    (crashes / "name").write_bytes(overflow)
    (crashes / "name-again").write_bytes(overflow + b"\x00\x00")
    (crashes / "checksum").write_bytes(b"TLV1\x02\x00")
    (crashes / "harmless").write_bytes(b"TLV1")

    report = triage(HostTarget(tlv_fuzzer), crashes, tmp_path / "min", seconds=5)

    assert sorted(b.error for b in report.buckets) == [
        "heap-buffer-overflow",
        "stack-buffer-overflow",
    ]
    assert sorted(len(b.testcases) for b in report.buckets) == [1, 2]
    assert report.not_reproduced == ["harmless"]
    for bucket in report.buckets:
        assert bucket.minimised and Path(bucket.minimised).stat().st_size <= len(overflow)
