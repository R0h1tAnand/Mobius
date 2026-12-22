"""`mobius intel` commands."""

from pathlib import Path
from typing import Annotated

import typer

from mobius.core.terminal import echo
from mobius.intel.fetch import FetchError
from mobius.intel.store import Store
from mobius.intel.sync import sync_android, sync_apple

DEFAULT_DB = Path("workspace/mobius.db")

app = typer.Typer(no_args_is_help=True, help="Track vendor security advisories.")

Database = Annotated[Path, typer.Option(help="Advisory database.")]


@app.command()
def android(month: str, db: Database = DEFAULT_DB) -> None:
    """Store an Android Security Bulletin, for example 2026-12."""
    try:
        result = sync_android(month, Store(db))
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    except FetchError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    echo(f"stored {result.stored} advisories from the {month} bulletin")


@app.command()
def apple(
    limit: Annotated[int, typer.Option(min=1, help="Newest releases to read.")] = 5,
    db: Database = DEFAULT_DB,
) -> None:
    """Store the newest Apple security releases."""
    try:
        result = sync_apple(limit, Store(db))
    except FetchError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    for message in result.errors:
        echo(f"error: {message}")
    echo(f"stored {result.stored} advisories")
    if result.errors:
        raise typer.Exit(1)


@app.command()
def search(
    cve: Annotated[str | None, typer.Option()] = None,
    component: Annotated[str | None, typer.Option(help="Substring, any case.")] = None,
    db: Database = DEFAULT_DB,
) -> None:
    """Query stored advisories."""
    for a in Store(db).search(cve, component):
        facts = " ".join(filter(None, (a.severity, a.kind)))
        echo(f"{a.cve}  {a.source} {a.release}  {a.component}  {facts}".rstrip())
