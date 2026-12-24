"""SQLAlchemy 2.0 engine & session management (SQLite WAL default, PostgreSQL ready)."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import settings


class Base(DeclarativeBase):
    pass


def build_engine(database_url: str | None = None) -> Engine:
    url = database_url or settings.database_url
    connect_args: dict[str, object] = {}
    if url.startswith("sqlite:///"):
        db_file = url.removeprefix("sqlite:///")
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
        connect_args = {"check_same_thread": False, "timeout": 15}

    eng = create_engine(url, future=True, pool_pre_ping=True, connect_args=connect_args)

    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return eng


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create all tables and indexes if they do not already exist, and apply safe column additions."""
    import app.repositories.models  # noqa: F401

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)

    # Lightweight idempotent column migrations for existing SQLite volumes
    inspector = inspect(eng)
    tables = set(inspector.get_table_names())
    if "incidents" in tables:
        cols = {c["name"] for c in inspector.get_columns("incidents")}
        with eng.begin() as conn:
            if "is_simulated" not in cols:
                conn.execute(text("ALTER TABLE incidents ADD COLUMN is_simulated BOOLEAN NOT NULL DEFAULT FALSE"))
            if "detection_source" not in cols:
                conn.execute(text("ALTER TABLE incidents ADD COLUMN detection_source VARCHAR(16) NOT NULL DEFAULT 'ML'"))
    if "devices" in tables:
        dcols = {c["name"] for c in inspector.get_columns("devices")}
        with eng.begin() as conn:
            if "vendor" not in dcols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN vendor VARCHAR(64) NOT NULL DEFAULT 'Siemens'"))
            if "firmware_version" not in dcols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN firmware_version VARCHAR(32) NOT NULL DEFAULT ''"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
