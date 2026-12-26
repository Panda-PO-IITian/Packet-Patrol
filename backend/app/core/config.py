import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent


class Settings(BaseSettings):
    """Central configuration loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
        hide_input_in_errors=True,
    )

    # Project Information
    PROJECT_NAME: str = "PacketPatrol"
    VERSION: str = "0.1.0"
    DESCRIPTION: str = "AI-Assisted Incident Response Command Center for Regulated Enterprise SOCs"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"
    DEBUG: bool = False
    API_V1_STR: str = "/api/v1"

    # CORS Origins
    BACKEND_CORS_ORIGINS: list[str] | str = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
    ]

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, list):
            return v
        return ["http://localhost:5173", "http://localhost:3000"]

    # Database Configuration
    POSTGRES_SERVER: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "packetpatrol"
    POSTGRES_PASSWORD: str = Field(default="", repr=False)
    POSTGRES_DB: str = "packetpatrol"
    DATABASE_URL: str | None = Field(default=None, repr=False)

    @field_validator("DATABASE_URL", mode="after")
    @classmethod
    def resolve_database_url(cls, v: str | None) -> str | None:
        if v and v.startswith("sqlite:///./"):
            v = v.replace("sqlite:///", "sqlite+aiosqlite:///", 1)
        if v and v.startswith("sqlite+aiosqlite:///./"):
            rel_path = v[len("sqlite+aiosqlite:///./") :]
            abs_path = (PROJECT_ROOT / rel_path).resolve()
            return f"sqlite+aiosqlite:///{abs_path.as_posix()}"
        return v

    @property
    def database(self) -> URL:
        """One connection target for Alembic, the API, and maintenance commands."""
        if self.DATABASE_URL:
            url = make_url(self.DATABASE_URL)
            if url.get_backend_name() == "sqlite":
                return url.set(drivername="sqlite+aiosqlite")
            if url.get_backend_name() not in ("postgres", "postgresql"):
                raise ValueError("Choose SQLite or PostgreSQL.")
            # libpq-style URLs from managed providers can include sslmode and channel_binding.
            if url.drivername == "postgresql+asyncpg" and not (
                {"sslmode", "channel_binding", "sslrootcert"} & url.query.keys()
            ):
                return url
            return url.set(drivername="postgresql+psycopg")
        if not self.POSTGRES_PASSWORD:
            return URL.create(
                "sqlite+aiosqlite", database=str(PROJECT_ROOT / "storage/packetpatrol.db")
            )
        return URL.create(
            "postgresql+psycopg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_SERVER,
            port=self.POSTGRES_PORT,
            database=self.POSTGRES_DB,
        )

    @property
    def sync_database(self) -> URL:
        return self.database.set(
            drivername="sqlite"
            if self.database.get_backend_name() == "sqlite"
            else "postgresql+psycopg"
        )

    # AI Configuration
    AI_PROVIDER: Literal["demo", "gemini"] = "demo"  # 'demo' or 'gemini'
    GEMINI_API_KEY: str = Field(default="", repr=False)
    GEMINI_MODEL: str = "gemini-3.8-flash"

    # Directories
    STORAGE_DIR: str = str((PROJECT_ROOT / "storage").resolve())
    DATA_DIR: str = str((PROJECT_ROOT / "backend" / "data").resolve())

    @field_validator("STORAGE_DIR", "DATA_DIR", mode="after")
    @classmethod
    def resolve_directory_paths(cls, v: str) -> str:
        p = Path(v)
        if not p.is_absolute():
            return str((PROJECT_ROOT / p).resolve())
        return str(p.resolve())

    @model_validator(mode="after")
    def validate_environment(self):
        if self.AI_PROVIDER == "gemini" and not self.GEMINI_API_KEY.strip():
            raise ValueError("Gemini mode requires a backend API key.")
        if self.ENVIRONMENT == "production":
            training = (
                os.getenv("VERCEL") == "1"
                and bool(os.getenv("BLOB_READ_WRITE_TOKEN"))
                and self.AI_PROVIDER == "demo"
                and self.DATABASE_URL == "sqlite+aiosqlite:////tmp/packet-patrol-workspace/training.db"
                and self.STORAGE_DIR == "/tmp/packet-patrol-workspace"
            )
            if (
                self.DEBUG
                or not self.DATABASE_URL
                or not training and not self.DATABASE_URL.startswith(
                    (
                        "postgres://",
                        "postgresql://",
                        "postgresql+asyncpg://",
                        "postgresql+psycopg://",
                    )
                )
            ):
                raise ValueError("Production requires DEBUG=false and an explicit PostgreSQL URL.")
            if not self.BACKEND_CORS_ORIGINS:
                raise ValueError("Configure the frontend origin.")
            for origin in self.BACKEND_CORS_ORIGINS:
                url = urlsplit(origin)
                if (
                    url.scheme != "https"
                    or not url.hostname
                    or "*" in origin
                    or url.username
                    or url.path
                    or url.query
                    or url.fragment
                ):
                    raise ValueError("Configure exact HTTPS origins in production.")
        return self


settings = Settings()
