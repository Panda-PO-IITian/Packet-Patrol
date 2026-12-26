"""One-time import of the private training snapshot into a dedicated PostgreSQL database."""
import hashlib
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from alembic import command
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.db.initialize import check_schema, migration_config
from app.models import Base

MARKER = "packetpatrol_import"


def copy_workspace(source, dest, save_file):
    check_schema(source)
    if source.exec_driver_sql("PRAGMA integrity_check").scalar() != "ok":
        raise ValueError("Damaged snapshot")
    if not source.scalar(text("SELECT count(*) FROM users WHERE role='LEAD'")):
        raise ValueError("Missing workspace lead")
    dest.execute(text("SET LOCAL TIME ZONE 'UTC'"))
    for table in Base.metadata.sorted_tables:
        if table.name == "user_sessions":
            continue  # Require fresh authentication after cutover.
        rows = []
        for record in source.execute(select(table)).mappings():
            row = dict(record)
            for field, value in row.items():
                if isinstance(value, datetime) and value.tzinfo is None:
                    row[field] = value.replace(tzinfo=UTC)
            if table.name in ("reports", "evidence"):
                path = Path(row.get("file_path") or row.get("storage_reference"))
                if path.is_absolute():
                    save_file(path.relative_to(settings.STORAGE_DIR).as_posix(), row["sha256"])
            rows.append(row)
        if rows:
            dest.execute(table.insert(), rows)
        if dest.scalar(select(func.count()).select_from(table)) != len(rows):
            raise RuntimeError("Row verification failed for " + table.name)


def ensure_workspace(url, snapshot):
    """Use a direct connection for migrations. DDL, data and import marker commit together."""
    target = make_url(url).set(drivername="postgresql+psycopg")
    database = create_engine(target, hide_parameters=True, poolclass=NullPool)
    with database.begin() as dest:
        dest.execute(text("SELECT pg_advisory_xact_lock(716498212)"))
        tables = set(inspect(dest).get_table_names())
        if tables and MARKER not in tables:
            raise RuntimeError("Refusing to import over an existing database")
        config = migration_config()
        config.attributes["connection"] = dest
        command.upgrade(config, "head")
        check_schema(dest)
        if MARKER in tables:
            if not dest.scalar(text("SELECT count(*) FROM packetpatrol_import")):
                raise RuntimeError("Missing import record")
            return
        with TemporaryDirectory() as folder:
            path = Path(folder) / "training.db"
            with snapshot(path) as (version, save_file):
                source = create_engine("sqlite:///" + str(path), poolclass=NullPool)
                with source.connect() as conn:
                    copy_workspace(conn, dest, save_file)
                dest.execute(text("CREATE TABLE packetpatrol_import (snapshot bigint PRIMARY KEY)"))
                dest.execute(text("INSERT INTO packetpatrol_import VALUES (:v)"), {"v": version})


def verified_content(content, digest):
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("Artifact integrity failure")
    return content
