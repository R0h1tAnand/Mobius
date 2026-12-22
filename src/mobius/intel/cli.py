"""`mobius intel` commands."""

from pathlib import Path
from typing import Annotated

import typer

from mobius.core.terminal import echo
from mobius.intel.android import bulletin_url, parse_bulletin
from mobius.intel.apple import INDEX_URL, csaf_url, latest_releases, parse_csaf
from mobius.intel.fetch import FetchError, fetch
from mobius.intel.store import Store

DEFAULT_DB = Path("workspace/mobius.db")

app = typer.Typer(no_args_is_help=True, help="Track vendor security advisories.")

Database = Annotated[Path, typer.Option(help="Advisory database.")]


@app.command()
def android(month: str, db: Database = DEFAULT_DB) -> None:
    """Store an Android Security Bulletin, for example 2026-12."""
    try:
        advisories = parse_bulletin(fetch(bulletin_url(month)), month)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    except FetchError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    if not advisories:
        echo("error: no advisories found, the page layout may have changed")
        raise typer.Exit(1)
    Store(db).add(advisories)
    echo(f"stored {len(advisories)} advisories from the {month} bulletin")


@app.command()
def apple(
    limit: Annotated[int, typer.Option(min=1, help="Newest releases to read.")] = 5,
    db: Database = DEFAULT_DB,
) -> None:
    """Store the newest Apple security releases."""
    try:
        releases = latest_releases(fetch(INDEX_URL), limit)
    except FetchError as error:
        echo(f"error: {error}")
        raise typer.Exit(1) from error
    if not releases:
        echo("error: no releases found, the page layout may have changed")
        raise typer.Exit(1)
    store = Store(db)
    failed = False
    for release in releases:
        try:
            advisories = parse_csaf(fetch(csaf_url(release)), release)
        except (FetchError, ValueError, KeyError) as error:
            echo(f"error: release {release}: {error}")
            failed = True
            continue
        store.add(advisories)
        echo(f"release {release}: stored {len(advisories)} advisories")
    if failed:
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
