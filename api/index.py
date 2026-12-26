"""Small, single-team training deployment. All durable state is in private Blob."""
import asyncio
import hashlib
import io
import logging
import os
import shutil
import sys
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
os.environ.update(
    ENVIRONMENT="production", DEBUG="false", AI_PROVIDER="demo",
    BACKEND_CORS_ORIGINS="https://packet-patrol-soc.vercel.app",
    STORAGE_DIR=str(ROOT), DATA_DIR=str(SOURCE / "data"),
    DATABASE_URL=f"sqlite+aiosqlite:///{ROOT}/training.db",
)

from app.db.initialize import initialize
from app.db.session import engine
from app.db.training import populate
from app.main import app as api

PREFIX = "training/v1/"
lock = asyncio.Lock()
version = -1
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
    async with lock:
        try:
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
