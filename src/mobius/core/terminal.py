"""Printing text that came from untrusted files or programs."""

import typer


def echo(line: str) -> None:
    # Never pass control characters from a target on to the terminal.
    typer.echo("".join(c if c.isprintable() else repr(c)[1:-1] for c in line))
