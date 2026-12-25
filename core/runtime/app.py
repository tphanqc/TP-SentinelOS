"""FastAPI application factory with async SentinelCore lifespan management."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from core.api.health import router as health_router
from core.configuration import SentinelSettings, get_logger
from core.runtime.lifecycle import SentinelCore

_logger = get_logger("core.runtime.app")


def create_app(
    settings: SentinelSettings | None = None,
    *,
    core: SentinelCore | None = None,
    auto_create_tables: bool = False,
    recover_workflows_on_startup: bool = True,
) -> FastAPI:
    """Create and configure the TP-SentinelOS FastAPI application."""
    sentinel_core = core or SentinelCore(
        settings=settings,
        auto_create_tables=auto_create_tables,
        recover_workflows_on_startup=recover_workflows_on_startup,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.core = sentinel_core
        await sentinel_core.start()
        try:
            yield
        finally:
            await sentinel_core.stop()

    app = FastAPI(
        title="TP-SentinelOS API",
        version=sentinel_core.settings.otel_service_version,
        description="Open-Source Autonomous Security Intelligence Platform",
        lifespan=lifespan,
    )
    app.state.core = sentinel_core
    app.include_router(health_router)

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(
        _request: Request,
        exc: Exception,
    ) -> JSONResponse:
        # Sanitized error response: never leak stack traces or internal secrets to callers.
        _logger.error("Unhandled API exception", extra={"error_type": type(exc).__name__})
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    return app
