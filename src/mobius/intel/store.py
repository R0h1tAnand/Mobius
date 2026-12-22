"""The local advisory database."""

from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from mobius.intel.models import Advisory


class _Base(DeclarativeBase):
    pass


class _Row(_Base):
    __tablename__ = "advisory"

    source: Mapped[str] = mapped_column(primary_key=True)
    release: Mapped[str] = mapped_column(primary_key=True)
    cve: Mapped[str] = mapped_column(primary_key=True)
    component: Mapped[str] = mapped_column(primary_key=True)
    severity: Mapped[str | None]
    kind: Mapped[str | None]
    detail: Mapped[str | None]
    url: Mapped[str]


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._engine = create_engine(f"sqlite:///{path}")
        _Base.metadata.create_all(self._engine)

    def add(self, advisories: list[Advisory]) -> None:
        with Session(self._engine) as session, session.begin():
            for advisory in advisories:
                session.merge(_Row(**advisory.model_dump()))

    def search(self, cve: str | None = None, component: str | None = None) -> list[Advisory]:
        query = select(_Row).order_by(_Row.source, _Row.release.desc(), _Row.cve)
        if cve:
            query = query.where(_Row.cve == cve.upper())
        if component:
            query = query.where(_Row.component.icontains(component, autoescape=True))
        with Session(self._engine) as session:
            return [
                Advisory.model_validate(row, from_attributes=True) for row in session.scalars(query)
            ]
