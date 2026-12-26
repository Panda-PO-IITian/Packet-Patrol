"""CI only. Import eight cases into a second, isolated PostgreSQL database twice."""
import asyncio
import os
import secrets
import shutil
from contextlib import contextmanager
from pathlib import Path

import psycopg
from sqlalchemy import create_engine, text

from app.core.config import settings
from app.core.security import hash_password
from app.db.cutover import ensure_workspace
from app.db.initialize import initialize
from app.db.training import populate


def run():
    if (settings.ENVIRONMENT != "test" or settings.AI_PROVIDER != "demo"
            or os.getenv("PACKETPATROL_DISPOSABLE_DB") != "yes"
            or settings.database.get_backend_name() != "sqlite"):
        raise RuntimeError("Use the disposable CI configuration")
    db = Path(settings.database.database)
    if db.exists():
        raise RuntimeError("Choose a clean SQLite file")
    initialize(fresh=True)
    digest = hash_password(secrets.token_urlsafe(24))
    asyncio.run(populate("test.lead", "Test Lead", digest))

    @contextmanager
    def snapshot(path):
        shutil.copyfile(db, path)
        yield 42, None

    with psycopg.connect(host="localhost", user="packetpatrol", dbname="packetpatrol",
                         autocommit=True) as conn:
        conn.execute("CREATE DATABASE packetpatrol_import_test")
    url = "postgresql+psycopg://packetpatrol@localhost/packetpatrol_import_test"
    ensure_workspace(url, snapshot)
    ensure_workspace(url, None)
    with create_engine(url).connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM incidents")) == 8
        assert conn.scalar(text("SELECT password_hash FROM users")) == digest
        assert conn.scalar(text("SELECT count(*) FROM user_sessions")) == 0
        assert conn.scalar(text("SELECT snapshot FROM packetpatrol_import")) == 42
        assert conn.scalar(text("SELECT min(vector_dims(embedding)) FROM knowledge_chunks")) == 384


if __name__ == "__main__":
    run()
