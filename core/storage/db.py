"""Async SQLAlchemy engine, session factory, and lifecycle manager."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from core.storage.models import Base


def _enable_sqlite_foreign_keys(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


class DatabaseManager:
    """Manages async SQLAlchemy engine pooling and session boundaries."""

    def __init__(self, database_url: str, *, echo: bool = False) -> None:
        self._database_url = database_url
        self._is_sqlite = database_url.lower().startswith("sqlite")

        engine_kwargs: dict[str, Any] = {"echo": echo}
        if self._is_sqlite:
            if ":memory:" in database_url:
                engine_kwargs["poolclass"] = StaticPool
                engine_kwargs["connect_args"] = {"check_same_thread": False}
        else:
            engine_kwargs["pool_pre_ping"] = True
            engine_kwargs["pool_size"] = 10
            engine_kwargs["max_overflow"] = 20

        self.engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        if self._is_sqlite:
            event.listen(self.engine.sync_engine, "connect", _enable_sqlite_foreign_keys)

        self.session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self.engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )

    @property
    def is_sqlite(self) -> bool:
        """Return True when connected to a SQLite backend (unit/CI test mode)."""
        return self._is_sqlite

    async def create_all(self) -> None:
        """Create all tables defined on `Base.metadata` (for isolated test fixtures)."""
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def drop_all(self) -> None:
        """Drop all tables defined on `Base.metadata`."""
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a managed AsyncSession that closes automatically on exit."""
        async with self.session_factory() as db_session:
            yield db_session

    async def healthcheck(self) -> bool:
        """Execute a lightweight connectivity probe (`SELECT 1`)."""
        async with self.engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar() == 1

    async def dispose(self) -> None:
        """Close all pooled database connections cleanly."""
        await self.engine.dispose()


def build_database_manager(database_url: str, *, echo: bool = False) -> DatabaseManager:
    """Create a configured `DatabaseManager` for PostgreSQL or async SQLite."""
    return DatabaseManager(database_url=database_url, echo=echo)
