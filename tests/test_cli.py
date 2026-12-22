from typer.testing import CliRunner

from mobius.cli import app
from mobius.core.tools import Tool, check_tools


def test_missing_tool_is_reported_without_path() -> None:
    (status,) = check_tools((Tool("definitely-not-installed", "nothing"),))
    assert status.path is None


def test_doctor_lists_tools() -> None:
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "adb" in result.output
