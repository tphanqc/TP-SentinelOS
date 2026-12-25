"""FastAPI liveness, readiness, and version endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status

from core.runtime.lifecycle import SentinelCore

router = APIRouter(tags=["health"])


def get_core(request: Request) -> SentinelCore:
    """FastAPI dependency returning the active `SentinelCore` attached to `app.state`."""
    core: SentinelCore = request.app.state.core
    return core


@router.get("/health/live")
async def health_live(core: SentinelCore = Depends(get_core)) -> dict[str, Any]:  # noqa: B008
    """Liveness probe confirming the API process is responsive."""
    return {
        "status": "alive",
        "service": core.settings.otel_service_name,
        "environment": core.settings.env,
        "started": core.is_started,
    }


@router.get("/health/ready")
async def health_ready(
    response: Response,
    core: SentinelCore = Depends(get_core),  # noqa: B008
) -> dict[str, Any]:
    """Readiness probe verifying database, event bus, and registered backing services."""
    report = await core.check_readiness()
    if not report.ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ready" if report.ready else "degraded",
        "started": report.started,
        "checked_at": report.checked_at.isoformat(),
        "dependencies": {
            name: {"healthy": dep.healthy, "detail": dep.detail}
            for name, dep in report.dependencies.items()
        },
    }


@router.get("/version")
async def service_version(core: SentinelCore = Depends(get_core)) -> dict[str, Any]:  # noqa: B008
    """Return service version and non-secret security posture metadata."""
    return {
        "service": core.settings.otel_service_name,
        "version": core.settings.otel_service_version,
        "environment": core.settings.env,
        "fail_closed": core.settings.fail_closed,
    }
