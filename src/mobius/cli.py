"""Command line entry point."""

import typer

from mobius.core.tools import check_tools

app = typer.Typer(no_args_is_help=True, help="Mobile OS vulnerability research workbench.")


@app.callback()
def root() -> None:
    pass


@app.command()
def doctor() -> None:
    """Show which external tools are available."""
    for status in check_tools():
        where = status.path or f"missing (needed for {status.tool.used_for})"
        typer.echo(f"{status.tool.name:<10} {where}")


def main() -> None:
    app()
