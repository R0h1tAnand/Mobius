import pytest
from typer.testing import CliRunner

from mobius.cli import app
from mobius.instrument.hooks import parse_java, parse_native


def test_parses_java_and_native_specs() -> None:
    assert parse_java("a.B").method is None
    assert parse_java("a.B#run").method == "run"
    assert parse_native("libx.so!entry").symbol == "entry"


@pytest.mark.parametrize("spec", ["", "a.B#", "#run"])
def test_rejects_bad_java_spec(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_java(spec)


def test_bad_native_spec_is_a_usage_error() -> None:
    result = CliRunner().invoke(app, ["trace", "a.b", "--native", "libx.so"])
    assert result.exit_code == 2
