"""Running a built fuzzer on the host or on an emulator."""

import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

REMOTE_DIR = "/data/local/tmp/mobius"


class TargetError(RuntimeError):
    pass


class Target(Protocol):
    def fuzz(self, corpus: Path, crashes: Path, seconds: int) -> str: ...

    def reproduce(self, testcase: Path) -> str: ...

    def minimise(self, testcase: Path, output: Path, seconds: int) -> None: ...


def _minimise_flags(output: str, seconds: int) -> list[str]:
    return ["-minimize_crash=1", f"-exact_artifact_path={output}", f"-max_total_time={seconds}"]


class HostTarget:
    def __init__(self, binary: Path) -> None:
        self.binary = str(binary.resolve())

    def _run(self, *arguments: str, timeout: int = 60) -> str:
        try:
            result = subprocess.run([self.binary, *arguments], capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise TargetError(f"fuzzer did not finish within {timeout} seconds") from error
        return result.stderr.decode(errors="replace")

    def fuzz(self, corpus: Path, crashes: Path, seconds: int) -> str:
        corpus.mkdir(parents=True, exist_ok=True)
        crashes.mkdir(parents=True, exist_ok=True)
        return self._run(
            f"-artifact_prefix={crashes}/",
            f"-max_total_time={seconds}",
            "-fork=1",
            "-ignore_crashes=1",
            str(corpus),
            timeout=seconds + 60,
        )

    def reproduce(self, testcase: Path) -> str:
        return self._run(str(testcase))

    def minimise(self, testcase: Path, output: Path, seconds: int) -> None:
        self._run(*_minimise_flags(str(output), seconds), str(testcase), timeout=seconds + 60)


class DeviceTarget:
    def __init__(self, binary: Path, serial: str) -> None:
        self.serial = serial
        self.binary = f"{REMOTE_DIR}/{binary.name}"
        self._shell(f"mkdir -p {REMOTE_DIR}")
        self._adb("push", str(binary), self.binary)
        self._shell(f"chmod 700 {shlex.quote(self.binary)}")

    def _adb(self, *arguments: str, timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
        try:
            result = subprocess.run(
                ["adb", "-s", self.serial, *arguments], capture_output=True, timeout=timeout
            )
        except subprocess.TimeoutExpired as error:
            raise TargetError(f"adb did not finish within {timeout} seconds") from error
        # A shell command passes on the fuzzer's exit status, which is non-zero on a crash.
        if result.returncode != 0 and arguments[0] != "shell":
            raise TargetError(result.stderr.decode(errors="replace").strip())
        return result

    def _shell(self, command: str, timeout: int = 120) -> str:
        result = self._adb("shell", command, timeout=timeout)
        return (result.stdout + result.stderr).decode(errors="replace")

    def _run(self, arguments: list[str], timeout: int = 60) -> str:
        return self._shell(shlex.join([self.binary, *arguments]), timeout)

    def fuzz(self, corpus: Path, crashes: Path, seconds: int) -> str:
        corpus.mkdir(parents=True, exist_ok=True)
        crashes.mkdir(parents=True, exist_ok=True)
        remote_corpus, remote_crashes = f"{REMOTE_DIR}/corpus", f"{REMOTE_DIR}/crashes"
        self._shell(f"rm -rf {remote_corpus} {remote_crashes}")
        self._shell(f"mkdir -p {remote_corpus} {remote_crashes}")
        self._adb("push", f"{corpus}/.", remote_corpus)
        output = self._run(
            [
                f"-artifact_prefix={remote_crashes}/",
                f"-max_total_time={seconds}",
                "-fork=1",
                "-ignore_crashes=1",
                remote_corpus,
            ],
            timeout=seconds + 60,
        )
        self._adb("pull", f"{remote_corpus}/.", str(corpus))
        self._adb("pull", f"{remote_crashes}/.", str(crashes))
        return output

    def reproduce(self, testcase: Path) -> str:
        remote = f"{REMOTE_DIR}/testcase"
        self._adb("push", str(testcase), remote)
        return self._run([remote])

    def minimise(self, testcase: Path, output: Path, seconds: int) -> None:
        remote_in, remote_out = f"{REMOTE_DIR}/testcase", f"{REMOTE_DIR}/minimised"
        self._shell(f"rm -f {remote_out}")
        self._adb("push", str(testcase), remote_in)
        self._run([*_minimise_flags(remote_out, seconds), remote_in], timeout=seconds + 60)
        with tempfile.TemporaryDirectory() as directory:
            pulled = Path(directory) / "minimised"
            try:
                self._adb("pull", remote_out, str(pulled))
            except TargetError:
                return  # Nothing smaller was found.
            output.write_bytes(pulled.read_bytes())
