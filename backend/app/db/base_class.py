"""Base declarative class and custom types for SQLAlchemy models."""

import json
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import Text
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator


class Base(DeclarativeBase):
    """Base declarative class for all PacketPatrol models."""

    pass


class SafeVector(TypeDecorator):
    """
    Vector type decorator that compiles to pgvector Vector(dim) on PostgreSQL,
    and falls back to JSON/Text on SQLite for local test environments.
    """

    impl = Text
    cache_ok = True

    def __init__(self, dim: int = 384, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.dim = dim

    def load_dialect_impl(self, dialect: Any) -> Any:
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Vector(self.dim))
        return dialect.type_descriptor(Text())

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        if dialect.name == "postgresql":
            return value
        # For non-PostgreSQL (e.g. SQLite), store as JSON string
        if isinstance(value, (list, tuple)):
            return json.dumps([float(x) for x in value])
        return str(value)

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        if dialect.name == "postgresql":
            return [float(x) for x in value]
        if isinstance(value, str):
            try:
                return json.loads(value)
            except Exception:
                return value
        return value
