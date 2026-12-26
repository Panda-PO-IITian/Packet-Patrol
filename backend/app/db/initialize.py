"""Prepare the schema and reference data without resetting the database."""

import argparse
import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import Connection

from app.core.config import settings
from app.db.seed import seed_database
from app.db.session import async_session_maker, engine
from app.models import Base

BACKEND = Path(__file__).resolve().parents[2]
REFERENCE = {
    "attack_techniques",
    "knowledge_sources",
    "knowledge_documents",
    "knowledge_chunks",
    "mock_infrastructure_assets",
    "mock_infrastructure_accounts",
}


def migration_config():
    return Config(str(BACKEND / "alembic.ini"))


def check_schema(conn: Connection):
    current = conn.scalar(text("SELECT version_num FROM alembic_version"))
    if current != ScriptDirectory.from_config(migration_config()).get_current_head():
        raise RuntimeError("Database upgrades are pending. Run python -m app.db.initialize.")


def preflight(conn: Connection, fresh: bool):
    tables = set(inspect(conn).get_table_names())
    if tables and "alembic_version" not in tables:
        raise RuntimeError(
            "Unmanaged database. Select a new database or review its migration history."
        )
    if not fresh:
        return
    extra = tables - set(Base.metadata.tables) - {"alembic_version"}
    if extra:
        raise RuntimeError("Unrecognized tables. Choose an empty database.")
    for name in sorted(tables - REFERENCE - {"alembic_version"}):
        if conn.execute(select(1).select_from(Base.metadata.tables[name]).limit(1)).first():
            raise RuntimeError(
                "Existing operator or activity data detected. No reset was performed."
            )
    for folder in ("reports", "evidence"):
        path = Path(settings.STORAGE_DIR) / folder
        if path.exists() and any(path.iterdir()):
            raise RuntimeError("Existing stored files detected. Choose a clean storage directory.")


async def load_reference_data():
    async with engine.connect() as conn:
        await conn.run_sync(check_schema)
    async with async_session_maker() as session:
        return await seed_database(session)


async def seed_and_close():
    try:
        return await load_reference_data()
    finally:
        await engine.dispose()


def initialize(fresh: bool = False):
    url = settings.sync_database
    if url.drivername == "sqlite":
        if not url.database or url.database == ":memory:":
            raise RuntimeError("Initialization requires a persistent SQLite file.")
        Path(url.database).parent.mkdir(parents=True, exist_ok=True)
    sync_engine = create_engine(url, hide_parameters=True)
    try:
        with sync_engine.connect() as conn:
            preflight(conn, fresh)
    finally:
        sync_engine.dispose()
    command.upgrade(migration_config(), "head")
    return asyncio.run(seed_and_close())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="Refuse a database with existing operators or activity.",
    )
    args = parser.parse_args()
    try:
        counts = initialize(args.fresh)
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    print("Database ready. Added reference records:")
    for name, value in counts.items():
        if not name.startswith("mock_bank_") and name != "users":
            print(f"  {name}: {value}")


if __name__ == "__main__":
    main()
