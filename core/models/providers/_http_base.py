"""Shared async HTTP retry, rate-limit classification, and schema validation utilities."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

import httpx

from core.models.base import (
    ModelCapabilities,
    ModelProviderError,
    ModelRateLimitError,
    ModelSchemaValidationError,
    ProviderHealth,
)

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$")

_JSON_TYPE_CHECKS: dict[str, tuple[type[Any], ...]] = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    py_types = _JSON_TYPE_CHECKS.get(expected_type)
    if py_types is None:
        return True
    return isinstance(value, py_types)


def parse_and_validate_structured_output(
    content: str,
    schema: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Parse JSON content and validate required fields/types against `schema`.

    Protects downstream agents against malformed or compromised provider outputs (§13).
    """
    if schema is None:
        return None

    cleaned = content.strip()
    fence_match = _CODE_FENCE_RE.match(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        msg = f"Model response is not valid JSON for requested schema: {exc}"
        raise ModelSchemaValidationError(msg) from exc

    if not isinstance(parsed, dict):
        msg = f"Expected JSON object matching schema, got {type(parsed).__name__}"
        raise ModelSchemaValidationError(msg)

    required_fields = schema.get("required", [])
    for field_name in required_fields:
        if field_name not in parsed:
            msg = f"Model JSON output missing required schema field: {field_name!r}"
            raise ModelSchemaValidationError(msg)

    properties = schema.get("properties", {})
    if schema.get("additionalProperties") is False and isinstance(properties, dict):
        unexpected = sorted(set(parsed.keys()) - set(properties.keys()))
        if unexpected:
            msg = f"Model JSON output contains unexpected fields: {unexpected}"
            raise ModelSchemaValidationError(msg)

    if isinstance(properties, dict):
        for field_name, field_spec in properties.items():
            if field_name not in parsed or not isinstance(field_spec, dict):
                continue
            expected_type = field_spec.get("type")
            if isinstance(expected_type, str) and not _matches_json_type(
                parsed[field_name], expected_type
            ):
                msg = (
                    f"Model JSON field {field_name!r} has wrong type "
                    f"(expected {expected_type!r}, got {type(parsed[field_name]).__name__})"
                )
                raise ModelSchemaValidationError(msg)

    return parsed


class BaseHttpModelAdapter:
    """Reusable async httpx transport helper with exponential backoff and health checks."""

    def __init__(
        self,
        *,
        capabilities: ModelCapabilities,
        base_url: str,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.05,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if max_retries < 0:
            msg = "max_retries cannot be negative"
            raise ValueError(msg)
        if base_backoff_seconds < 0:
            msg = "base_backoff_seconds cannot be negative"
            raise ValueError(msg)
        self._capabilities = capabilities
        self._base_url = base_url.rstrip("/")
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._transport = transport

    @property
    def capabilities(self) -> ModelCapabilities:
        """Static capabilities advertised by this adapter."""
        return self._capabilities

    def _build_client(self, timeout_seconds: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            transport=self._transport,
        )

    async def post_json_with_retry(
        self,
        *,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> tuple[dict[str, Any], float]:
        """POST JSON payload with bounded retries, backoff, and latency measurement."""
        start = time.perf_counter()
        last_error: Exception | None = None

        async with self._build_client(timeout_seconds) as client:
            for attempt in range(self._max_retries + 1):
                try:
                    response = await client.post(url, headers=headers, json=payload)
                except httpx.TimeoutException as exc:
                    last_error = ModelProviderError(
                        f"{self._capabilities.provider_kind} request timed out after "
                        f"{timeout_seconds}s"
                    )
                    if attempt < self._max_retries:
                        await self._sleep_backoff(attempt)
                        continue
                    raise last_error from exc
                except httpx.HTTPError as exc:
                    last_error = ModelProviderError(
                        f"{self._capabilities.provider_kind} transport error: {type(exc).__name__}"
                    )
                    if attempt < self._max_retries:
                        await self._sleep_backoff(attempt)
                        continue
                    raise last_error from exc

                if response.status_code == 200:
                    try:
                        data = response.json()
                    except ValueError as exc:
                        msg = (
                            f"{self._capabilities.provider_kind} returned invalid JSON body"
                        )
                        raise ModelSchemaValidationError(msg) from exc
                    if not isinstance(data, dict):
                        msg = (
                            f"{self._capabilities.provider_kind} returned non-object JSON payload"
                        )
                        raise ModelSchemaValidationError(msg)
                    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
                    return data, elapsed_ms

                if response.status_code == 429:
                    last_error = ModelRateLimitError(
                        f"{self._capabilities.provider_kind} rate limited (HTTP 429)"
                    )
                    if attempt < self._max_retries:
                        await self._sleep_backoff(attempt)
                        continue
                    raise last_error

                if response.status_code in _RETRYABLE_STATUS_CODES:
                    last_error = ModelProviderError(
                        f"{self._capabilities.provider_kind} transient HTTP {response.status_code}"
                    )
                    if attempt < self._max_retries:
                        await self._sleep_backoff(attempt)
                        continue
                    raise last_error

                msg = (
                    f"{self._capabilities.provider_kind} returned non-retryable "
                    f"HTTP {response.status_code}"
                )
                raise ModelProviderError(msg)

        raise last_error or ModelProviderError(
            f"{self._capabilities.provider_kind} failed after retries"
        )

    async def probe_health_endpoint(
        self,
        *,
        url: str,
        headers: dict[str, str],
        timeout_seconds: float = 5.0,
    ) -> ProviderHealth:
        """Probe provider health via GET endpoint without leaking secret headers."""
        start = time.perf_counter()
        try:
            async with self._build_client(timeout_seconds) as client:
                response = await client.get(url, headers=headers)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            healthy = 200 <= response.status_code < 300
            return ProviderHealth(
                provider_kind=self._capabilities.provider_kind,
                model_id=self._capabilities.model_id,
                healthy=healthy,
                latency_ms=elapsed_ms,
                error=None if healthy else f"HTTP {response.status_code}",
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            return ProviderHealth(
                provider_kind=self._capabilities.provider_kind,
                model_id=self._capabilities.model_id,
                healthy=False,
                latency_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    async def _sleep_backoff(self, attempt: int) -> None:
        if self._base_backoff_seconds > 0:
            await asyncio.sleep(self._base_backoff_seconds * (2**attempt))
