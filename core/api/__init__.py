"""FastAPI HTTP and streaming API routers for TP-SentinelOS."""

from core.api.health import get_core
from core.api.health import router as health_router

__all__ = ["get_core", "health_router"]
