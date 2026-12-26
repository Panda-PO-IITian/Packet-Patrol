"""Store hosted files individually so different functions never replace a shared archive."""
import hashlib
import os
from pathlib import Path

from app.core.config import settings


def hosted():
    return os.getenv("VERCEL") == "1" and settings.database.get_backend_name() == "postgresql"


def key(digest: str) -> str:
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("Invalid artifact digest")
    return "workspace/v2/files/" + digest


async def persist(content: bytes):
    if hosted():
        from vercel.blob import put_blob

        await put_blob(key(hashlib.sha256(content).hexdigest()), content,
                       access="private", allow_overwrite=True, add_random_suffix=False)


async def restore(path: Path, digest: str):
    if hosted() and not path.exists():
        from vercel.blob import get_blob

        content = (await get_blob(key(digest), access="private")).body
        if hashlib.sha256(content).hexdigest() != digest:
            raise RuntimeError("Stored file integrity check failed")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
