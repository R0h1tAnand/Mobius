"""Markdown reports from triage results."""

import hashlib
import shlex
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

from mobius.binary.native import analyze_native
from mobius.fuzz.triage import TriageReport
from mobius.intel.models import Advisory

MAX_REPRODUCER_BYTES = 4096


def _plain(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in text)


def _inline(text: str) -> str:
    """Keep text from a target or a web page from being read as Markdown or HTML."""
    return "".join(f"\\{c}" if c in "\\`*_[]<>#|" else c for c in _plain(text))


def _fenced(text: str) -> str:
    return _plain(text).replace("```", "'''")


_environment = Environment(
    loader=PackageLoader("mobius.report"),
    trim_blocks=True,
    keep_trailing_newline=True,
    undefined=StrictUndefined,
    autoescape=False,  # The output is Markdown; the filters below do the escaping.
)
_environment.filters.update(inline=_inline, fenced=_fenced, shell=shlex.quote)


def render(triage: TriageReport, binary: Path, advisories: list[Advisory]) -> str:
    data = binary.read_bytes()
    buckets = []
    for bucket in triage.buckets:
        item = {"bucket": bucket, "testcase": "", "size": 0, "shown": 0, "truncated": False}
        if bucket.minimised and Path(bucket.minimised).is_file():
            testcase = Path(bucket.minimised).read_bytes()
            shown = testcase[:MAX_REPRODUCER_BYTES]
            item.update(
                testcase=shown.hex(),
                size=len(testcase),
                shown=len(shown),
                truncated=len(shown) < len(testcase),
            )
        buckets.append(item)
    return _environment.get_template("crash.md.j2").render(
        target=binary.name,
        sha256=hashlib.sha256(data).hexdigest(),
        native=analyze_native(data, binary.name)[0],
        advisories=advisories,
        buckets=buckets,
        not_reproduced=triage.not_reproduced,
    )
