"""Small, single-team training deployment. PostgreSQL with private Blob artifacts."""
import asyncio
import hashlib
import io
import logging
import os
import shutil
import sys
from contextlib import contextmanager

from sqlalchemy import text
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from vercel.blob import (
    BlobError,
    BlobNotFoundError,
    delete_blob,
    get_blob,
    head_blob,
    put_blob,
    query_blobs,
)

SOURCE = Path(__file__).resolve().parents[1] / "backend"
ROOT = Path("/tmp/packet-patrol-workspace")
sys.path.insert(0, str(SOURCE))
POSTGRES = bool(os.getenv("DATABASE_URL"))
if not POSTGRES:
    os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{ROOT}/training.db"
elif not os.environ["DATABASE_URL"].startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
    raise RuntimeError("Expected a PostgreSQL connection string")
os.environ.setdefault("GEMINI_MODEL", "gemini-3.1-flash-lite")
os.environ.setdefault("AI_PROVIDER", "gemini" if os.getenv("GEMINI_API_KEY", "").strip() else "demo")
os.environ.update(
    ENVIRONMENT="production", DEBUG="false",
    BACKEND_CORS_ORIGINS="https://packet-patrol-soc.vercel.app",
    STORAGE_DIR=str(ROOT), DATA_DIR=str(SOURCE / "data"),
)

from app.db.cutover import ensure_workspace, verified_content
from app.db.initialize import initialize
from app.db.session import engine
from app.db.training import populate
from app.main import app as api

PREFIX = "training/v1/"
lock = asyncio.Lock()
version = -1
initialized = False
CUTOVER = "workspace/v2/postgresql"
log = logging.getLogger("workspace")


def key(n):
    return f"{PREFIX}{n:012d}.zip"


def pack():
    out = io.BytesIO()
    with ZipFile(out, "w", compression=ZIP_DEFLATED, compresslevel=2) as archive:
        for path in ROOT.rglob("*"):
            if path.is_file() and not path.is_symlink():
                archive.write(path, path.relative_to(ROOT))
    return out.getvalue()


def clear():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    ROOT.mkdir(mode=0o700)


def unpack(data):
    with ZipFile(io.BytesIO(data)) as archive:
        if "training.db" not in archive.namelist():
            raise RuntimeError("Invalid training snapshot")
        for item in archive.namelist():
            if not (ROOT / item).resolve().is_relative_to(ROOT):
                raise RuntimeError("Invalid training path")
        clear()
        archive.extractall(ROOT)


async def save(previous):
    global version
    await engine.dispose()
    # The next name is deterministic. Only one writer can create it.
    await put_blob(key(previous + 1), pack(), access="private", allow_overwrite=False,
                   add_random_suffix=False, content_type="application/zip")
    version = previous + 1
    if version > 3:
        try:
            await delete_blob(key(version - 3))
        except BlobError:
            log.warning("Snapshot cleanup deferred")


async def refresh():
    global version
    if version > 0 and (ROOT / "training.db").exists():
        try:
            await head_blob(key(version + 1))
        except BlobNotFoundError:
            # Older versions are pruned, so also verify this one still exists.
            try:
                await head_blob(key(version))
                return
            except BlobNotFoundError:
                pass
    versions = [int(Path(row.pathname).stem) async for row in query_blobs(prefix=PREFIX)
                if row.pathname.endswith(".zip") and Path(row.pathname).stem.isdigit()]
    latest = max(versions, default=0)
    if latest == version and (ROOT / "training.db").exists():
        return
    if latest < version:
        raise RuntimeError("Stale snapshot listing")
    await engine.dispose()
    version = -1
    if latest:
        unpack((await get_blob(key(latest), access="private")).body)
        version = latest
        return
    if not os.getenv("TRAINING_INITIAL_HASH", "").startswith("pbkdf2_sha256$"):
        raise RuntimeError("Missing initial workspace")
    clear()
    await asyncio.to_thread(initialize, True)
    await populate(os.environ["TRAINING_LEAD"], os.environ["TRAINING_NAME"],
                   os.environ["TRAINING_INITIAL_HASH"])
    import sqlite3
    with sqlite3.connect(ROOT / "training.db") as connection:
        counts = connection.execute(
            "SELECT count(*), count(distinct incident_type), count(distinct created_at) FROM incidents"
        ).fetchone()
        if counts != (8, 8, 8) or connection.execute(
            "SELECT count(*) FROM users WHERE role='LEAD' AND must_change_password=1"
        ).fetchone()[0] != 1:
            raise RuntimeError("Unexpected training workspace")
    await save(0)



@contextmanager
def snapshot(path):
    from vercel.blob import sync
    from app.services.artifacts import key as file_key

    def latest():
        return max(int(Path(row.pathname).stem) for row in sync.query_blobs(prefix=PREFIX)
                   if row.pathname.endswith(".zip") and Path(row.pathname).stem.isdigit())

    number = latest()
    with ZipFile(io.BytesIO(sync.get_blob(key(number), access="private").body)) as archive:
        path.write_bytes(archive.read("training.db"))

        def save_file(name, digest):
            content = verified_content(archive.read(name), digest)
            sync.put_blob(file_key(digest), content, access="private",
                          add_random_suffix=False, allow_overwrite=True)

        yield number, save_file
        if number != latest():
            raise RuntimeError("Workspace changed during import")


async def postgres_request(request, call_next):
    global initialized
    if not initialized:
        async with lock:
            if not initialized:
                direct = os.getenv("DATABASE_URL_UNPOOLED") or os.environ["DATABASE_URL"]
                await asyncio.to_thread(ensure_workspace, direct, snapshot)
                async with engine.connect() as conn:
                    await conn.execute(text("SELECT snapshot FROM packetpatrol_import"))
                await put_blob(CUTOVER, b"postgresql", access="private", allow_overwrite=True,
                               add_random_suffix=False)
                initialized = True
    if request.url.path == "/api/v1/ready":
        await head_blob(CUTOVER)
    return await call_next(request)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def workspace(request, call_next):
    global version
    path = request.url.path
    if path in {"/api/v1/health", "/api/v1/scenarios/public-demo", "/api/v1/ai/status"}:
        return await call_next(request)
    if path not in {"/api/v1/ready", "/api/v1/auth/login", "/api/v1/scenarios",
                    "/api/v1/attack/techniques", "/api/v1/attack/version"} and not request.headers.get("authorization"):
        return JSONResponse({"detail": "Sign in required"}, status_code=401)
    if POSTGRES:
        try:
            return await postgres_request(request, call_next)
        except Exception as exc:
            log.error("PostgreSQL workspace unavailable: %s", type(exc).__name__)
            return JSONResponse({"detail": "Workspace unavailable."}, status_code=503)
    async with lock:
        try:
            try:
                await head_blob(CUTOVER)
            except BlobNotFoundError:
                pass
            else:
                raise RuntimeError("Restore DATABASE_URL after cutover")
            await refresh()
            old = version
            # Buffer responses to writes until their commits are durable.
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                before = hashlib.sha256((ROOT / "training.db").read_bytes()).digest()
                version = -1
                response = await call_next(request)
                if 200 <= response.status_code < 300:
                    if before != hashlib.sha256((ROOT / "training.db").read_bytes()).digest():
                        await save(old)
                    else:
                        version = old
                elif before == hashlib.sha256((ROOT / "training.db").read_bytes()).digest():
                    version = old
                return response
            return await call_next(request)
        except Exception as exc:  # noqa: BLE001 - fail closed on storage or application errors
            version = -1
            log.error("Workspace unavailable: %s", type(exc).__name__)
            return JSONResponse({"detail": "Workspace unavailable. Refresh and retry."},
                                status_code=503, headers={"Cache-Control":"no-store"})


app.mount("/", api)
