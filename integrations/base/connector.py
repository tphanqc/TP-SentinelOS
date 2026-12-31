"""Isolated BaseIntegrationConnector enforcing capabilities, secrets, retries, and evidence.

Architectural invariants:
- Connectors default to read-only (`can_read=True, can_write=False`). Any write operation
  attempted without `can_write=True` AND a non-expired AgentTrust `ExecutionGrant` is
  hard-blocked before transport dispatch.
- Credentials are resolved exclusively via `SecretsProvider` under an
  `integration_executor` caller context and are NEVER logged, embedded in exceptions,
  or persisted into evidence metadata.
- All raw responses are deterministically hashed (SHA-256) and archived in `EvidenceStore`
  when configured so downstream `SecurityEvent` and `AgentFinding` records carry full
  forensic provenance.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, Self
from uuid import UUID, uuid5

import httpx
from opentelemetry import trace
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.configuration.logging import get_logger
from core.configuration.telemetry import TelemetryRuntime, current_trace_id
from core.schemas.actions import ExecutionGrant
from core.schemas.evidence import DataClassification, EvidenceRecord, compute_sha256
from core.storage.evidence_store import EvidenceStore
from security.secrets.vault_adapter import (
    SecretAccessContext,
    SecretsProvider,
    SecretValue,
)

_LOGGER = get_logger("integrations.base.connector")
_DEFAULT_EVIDENCE_NAMESPACE = UUID("8b76e13b-6c4d-4d0e-9a8d-41e7794e1f90")
_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

ConnectorHealthStatus = Literal["healthy", "degraded", "unhealthy", "circuit_open"]


class CircuitBreakerState(StrEnum):
    """Circuit breaker lifecycle states protecting external security tools."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ConnectorError(RuntimeError):
    """Base exception raised by integration connectors."""


class ConnectorCapabilityError(ConnectorError):
    """Raised when a connector operation violates read/write or grant capabilities."""


class ConnectorRateLimitError(ConnectorError):
    """Raised when a connector exceeds its configured token-bucket rate limit."""


class ConnectorCircuitOpenError(ConnectorError):
    """Raised when a connector's circuit breaker is open and failing fast."""


class ConnectorRequestError(ConnectorError):
    """Raised when an upstream integration request fails after bounded retries."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class ConnectorCapabilities(BaseModel):
    """Explicit capability flags governing what a connector is allowed to perform."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    can_read: bool = True
    can_write: bool = False
    supports_streaming: bool = False
    allowed_operations: frozenset[str] = Field(default_factory=frozenset)


class ConnectorConfig(BaseModel):
    """Typed, secret-free configuration for an external security integration connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_id: str = Field(min_length=1, max_length=64)
    integration_type: str = Field(min_length=1, max_length=64)
    base_url: str = Field(min_length=1, max_length=512)
    capabilities: ConnectorCapabilities = Field(default_factory=ConnectorCapabilities)
    secret_refs: dict[str, str] = Field(default_factory=dict)
    verify_tls: bool = True
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    max_retries: int = Field(default=3, ge=0, le=10)
    backoff_base_seconds: float = Field(default=0.25, ge=0.0, le=30.0)
    backoff_max_seconds: float = Field(default=5.0, ge=0.0, le=60.0)
    circuit_breaker_threshold: int = Field(default=3, ge=1, le=100)
    circuit_breaker_cooldown_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)
    rate_limit_rps: float = Field(default=10.0, gt=0.0, le=10_000.0)
    rate_limit_burst: int = Field(default=20, ge=1, le=100_000)
    rate_limit_wait: bool = False
    default_classification: DataClassification = "internal"
    max_response_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)

    @field_validator("connector_id", "integration_type")
    @classmethod
    def _validate_identifier(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            msg = f"Connector identifier cannot be blank or contain whitespace: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("https://") or cleaned.startswith("http://")):
            msg = f"Connector base_url must use http:// or https://: {value!r}"
            raise ValueError(msg)
        return cleaned


class ConnectorHealth(BaseModel):
    """Point-in-time health and circuit-breaker status of an integration connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    connector_id: str
    integration_type: str
    status: ConnectorHealthStatus
    circuit_state: CircuitBreakerState
    consecutive_failures: int = Field(ge=0)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    detail: str = ""


class ConnectorMetrics(BaseModel):
    """Operational telemetry snapshot for an integration connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_requests: int = Field(default=0, ge=0)
    successful_requests: int = Field(default=0, ge=0)
    failed_requests: int = Field(default=0, ge=0)
    retries_performed: int = Field(default=0, ge=0)
    rate_limited_count: int = Field(default=0, ge=0)
    circuit_open_rejections: int = Field(default=0, ge=0)
    evidence_records_archived: int = Field(default=0, ge=0)
    evidence_bytes_archived: int = Field(default=0, ge=0)


class TokenBucketRateLimiter:
    """Async token-bucket rate limiter with injectable monotonic clock for deterministic tests."""

    def __init__(
        self,
        *,
        rate_per_second: float,
        burst_capacity: int,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if rate_per_second <= 0.0:
            msg = "rate_per_second must be positive"
            raise ValueError(msg)
        if burst_capacity < 1:
            msg = "burst_capacity must be >= 1"
            raise ValueError(msg)
        self._rate = float(rate_per_second)
        self._capacity = float(burst_capacity)
        self._tokens = float(burst_capacity)
        self._clock = clock or time.monotonic
        self._last_refill = self._clock()
        self._lock = asyncio.Lock()

    def _refill_locked(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0.0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now

    async def acquire(self, *, wait: bool = False) -> None:
        """Consume one request token, waiting or raising `ConnectorRateLimitError`."""
        while True:
            async with self._lock:
                now = self._clock()
                self._refill_locked(now)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                needed = (1.0 - self._tokens) / self._rate
            if not wait:
                msg = f"Rate limit exceeded (retry after {needed:.3f}s)"
                raise ConnectorRateLimitError(msg)
            await asyncio.sleep(min(needed, 1.0))


class BaseIntegrationConnector:
    """Base class for all TP-SentinelOS SIEM, NDR, TI, and Firewall connectors."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        telemetry: TelemetryRuntime | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> None:
        self._config = config
        self._secrets_provider = secrets_provider
        self._evidence_store = evidence_store
        self._telemetry = telemetry
        self._transport = transport
        self._clock = clock or time.monotonic
        self._sleep_fn = sleep_fn or asyncio.sleep

        self._rate_limiter = TokenBucketRateLimiter(
            rate_per_second=config.rate_limit_rps,
            burst_capacity=config.rate_limit_burst,
            clock=self._clock,
        )

        # Circuit-breaker state
        self._circuit_state = CircuitBreakerState.CLOSED
        self._consecutive_failures = 0
        self._circuit_opened_at: float | None = None

        # Operational metrics counters
        self._total_requests = 0
        self._successful_requests = 0
        self._failed_requests = 0
        self._retries_performed = 0
        self._rate_limited_count = 0
        self._circuit_open_rejections = 0
        self._evidence_records_archived = 0
        self._evidence_bytes_archived = 0

        self._client: httpx.AsyncClient | None = None

    @property
    def connector_id(self) -> str:
        """Return the unique connector identifier."""
        return self._config.connector_id

    @property
    def integration_type(self) -> str:
        """Return the integration technology type (e.g., `wazuh`, `suricata`)."""
        return self._config.integration_type

    @property
    def config(self) -> ConnectorConfig:
        """Return the immutable connector configuration."""
        return self._config

    @property
    def capabilities(self) -> ConnectorCapabilities:
        """Return the connector's enforced read/write capabilities."""
        return self._config.capabilities

    @property
    def circuit_state(self) -> CircuitBreakerState:
        """Return the current circuit breaker state (advancing OPEN -> HALF_OPEN on cooldown)."""
        if (
            self._circuit_state == CircuitBreakerState.OPEN
            and self._circuit_opened_at is not None
            and (self._clock() - self._circuit_opened_at)
            >= self._config.circuit_breaker_cooldown_seconds
        ):
            self._circuit_state = CircuitBreakerState.HALF_OPEN
        return self._circuit_state

    def metrics(self) -> ConnectorMetrics:
        """Return a snapshot of connector operational counters."""
        return ConnectorMetrics(
            total_requests=self._total_requests,
            successful_requests=self._successful_requests,
            failed_requests=self._failed_requests,
            retries_performed=self._retries_performed,
            rate_limited_count=self._rate_limited_count,
            circuit_open_rejections=self._circuit_open_rejections,
            evidence_records_archived=self._evidence_records_archived,
            evidence_bytes_archived=self._evidence_bytes_archived,
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._config.base_url,
                timeout=self._config.timeout_seconds,
                verify=self._config.verify_tls,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        """Close the underlying async HTTP transport client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> Self:
        self._get_client()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    # ------------------------------------------------------------------
    # Capability & Authorization Guards
    # ------------------------------------------------------------------

    def enforce_capability(
        self,
        *,
        mode: Literal["read", "write"],
        operation: str,
        grant: ExecutionGrant | None = None,
        now: datetime | None = None,
    ) -> None:
        """Enforce connector read/write capabilities and mandatory write `ExecutionGrant`."""
        caps = self._config.capabilities
        if caps.allowed_operations and operation not in caps.allowed_operations:
            msg = (
                f"Operation {operation!r} is not permitted on connector "
                f"{self.connector_id!r}"
            )
            raise ConnectorCapabilityError(msg)

        if mode == "read":
            if not caps.can_read:
                msg = f"Connector {self.connector_id!r} does not have read capability"
                raise ConnectorCapabilityError(msg)
            return

        if not caps.can_write:
            msg = (
                f"Write operation {operation!r} denied: connector "
                f"{self.connector_id!r} is configured read-only"
            )
            raise ConnectorCapabilityError(msg)

        if grant is None:
            msg = (
                f"Write operation {operation!r} on connector {self.connector_id!r} "
                f"requires an AgentTrust ExecutionGrant"
            )
            raise ConnectorCapabilityError(msg)

        check_time = now or datetime.now(UTC)
        if check_time >= grant.expires_at:
            msg = (
                f"Write operation {operation!r} denied: ExecutionGrant "
                f"{grant.grant_id} is expired"
            )
            raise ConnectorCapabilityError(msg)

    # ------------------------------------------------------------------
    # Isolated Credential Injection via SecretsProvider
    # ------------------------------------------------------------------

    async def resolve_secret(
        self,
        logical_key: str,
        *,
        purpose: str,
        investigation_id: UUID | None = None,
        trace_id: str | None = None,
    ) -> SecretValue:
        """Resolve a configured secret reference strictly inside the integration executor."""
        if self._secrets_provider is None:
            msg = (
                f"Connector {self.connector_id!r} requires a SecretsProvider to resolve "
                f"credential {logical_key!r}"
            )
            raise ConnectorError(msg)

        secret_name = self._config.secret_refs.get(logical_key)
        if not secret_name:
            msg = (
                f"Connector {self.connector_id!r} has no secret_refs entry for "
                f"{logical_key!r}"
            )
            raise ConnectorError(msg)

        context = SecretAccessContext(
            caller_type="integration_executor",
            caller_id=f"integration:{self.connector_id}",
            purpose=purpose,
            trace_id=trace_id or current_trace_id() or "unknown",
            investigation_id=str(investigation_id) if investigation_id is not None else None,
        )
        return await self._secrets_provider.get_secret(secret_name, context=context)

    # ------------------------------------------------------------------
    # Evidence Archival
    # ------------------------------------------------------------------

    def archive_evidence(
        self,
        payload: bytes | str | Mapping[str, Any] | list[Any],
        *,
        operation: str,
        investigation_id: UUID | None = None,
        content_type: str = "application/json",
        classification: DataClassification | None = None,
        metadata: dict[str, Any] | None = None,
        collected_at: datetime | None = None,
    ) -> tuple[str, EvidenceRecord | None]:
        """Hash and archive raw connector payload in `EvidenceStore` (if configured)."""
        if isinstance(payload, bytes):
            raw_bytes = payload
        elif isinstance(payload, str):
            raw_bytes = payload.encode("utf-8")
        else:
            raw_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

        digest = compute_sha256(raw_bytes)
        if self._evidence_store is None:
            return digest, None

        effective_inv = investigation_id or uuid5(
            _DEFAULT_EVIDENCE_NAMESPACE,
            f"connector:{self.connector_id}",
        )
        safe_meta: dict[str, Any] = {
            "connector_id": self.connector_id,
            "integration_type": self.integration_type,
            "operation": operation,
        }
        if metadata:
            for key, val in metadata.items():
                low = key.lower()
                if any(
                    tok in low
                    for tok in ("password", "secret", "token", "api_key", "authorization")
                ):
                    safe_meta[key] = "***REDACTED***"
                else:
                    safe_meta[key] = val

        record = self._evidence_store.put(
            raw_bytes,
            investigation_id=effective_inv,
            source_tool=f"{self.connector_id}.{operation}",
            collected_by=f"integration:{self.connector_id}",
            content_type=content_type,
            classification=classification or self._config.default_classification,
            metadata=safe_meta,
            collected_at=collected_at,
        )
        self._evidence_records_archived += 1
        self._evidence_bytes_archived += len(raw_bytes)
        return record.digest, record

    # ------------------------------------------------------------------
    # Resilient HTTP Dispatch (Rate Limit + Circuit Breaker + Retries + OTel)
    # ------------------------------------------------------------------

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_opened_at = None
        self._circuit_state = CircuitBreakerState.CLOSED
        self._successful_requests += 1

    def _record_failure(self) -> None:
        self._failed_requests += 1
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._config.circuit_breaker_threshold:
            self._circuit_state = CircuitBreakerState.OPEN
            self._circuit_opened_at = self._clock()

    def _ensure_circuit_allows(self) -> None:
        state = self.circuit_state
        if state == CircuitBreakerState.OPEN:
            self._circuit_open_rejections += 1
            msg = (
                f"Circuit breaker OPEN for connector {self.connector_id!r} after "
                f"{self._consecutive_failures} consecutive failures"
            )
            raise ConnectorCircuitOpenError(msg)

    async def request(
        self,
        method: str,
        path: str,
        *,
        operation: str,
        mode: Literal["read", "write"] = "read",
        grant: ExecutionGrant | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
        archive_response: bool = True,
        investigation_id: UUID | None = None,
        classification: DataClassification | None = None,
        expected_statuses: frozenset[int] = frozenset({200}),
    ) -> tuple[httpx.Response, str, EvidenceRecord | None]:
        """Execute a governed, rate-limited, circuit-broken, retried HTTP request."""
        self.enforce_capability(mode=mode, operation=operation, grant=grant)
        self._ensure_circuit_allows()

        try:
            await self._rate_limiter.acquire(wait=self._config.rate_limit_wait)
        except ConnectorRateLimitError:
            self._rate_limited_count += 1
            raise

        self._total_requests += 1
        tracer = (
            self._telemetry.get_tracer("sentinelos.integrations")
            if self._telemetry is not None
            else trace.get_tracer("sentinelos.integrations")
        )

        with tracer.start_as_current_span(f"integration.{self.connector_id}.{operation}") as span:
            span.set_attribute("sentinel.connector.id", self.connector_id)
            span.set_attribute("sentinel.connector.type", self.integration_type)
            span.set_attribute("sentinel.connector.operation", operation)
            span.set_attribute("sentinel.connector.mode", mode)

            client = self._get_client()
            last_error: ConnectorRequestError | None = None
            max_attempts = 1 + self._config.max_retries

            for attempt in range(1, max_attempts + 1):
                try:
                    response = await client.request(
                        method=method.upper(),
                        url=path,
                        params=params,
                        json=json_body,
                        headers=headers,
                        auth=auth,
                    )
                except (
                    httpx.TimeoutException,
                    httpx.NetworkError,
                    httpx.RemoteProtocolError,
                ) as exc:
                    last_error = ConnectorRequestError(
                        f"Network error calling {self.connector_id}.{operation}: "
                        f"{type(exc).__name__}",
                        retryable=True,
                    )
                    if attempt < max_attempts:
                        self._retries_performed += 1
                        delay = min(
                            self._config.backoff_max_seconds,
                            self._config.backoff_base_seconds * (2 ** (attempt - 1)),
                        )
                        if delay > 0.0:
                            await self._sleep_fn(delay)
                        continue
                    self._record_failure()
                    span.set_attribute("sentinel.connector.error", str(last_error))
                    raise last_error from exc

                status_code = response.status_code
                span.set_attribute("http.status_code", status_code)

                if status_code in expected_statuses:
                    raw_content = response.content
                    if len(raw_content) > self._config.max_response_bytes:
                        self._record_failure()
                        msg = (
                            f"Response from {self.connector_id}.{operation} exceeded "
                            f"max_response_bytes ({len(raw_content)} > "
                            f"{self._config.max_response_bytes})"
                        )
                        raise ConnectorRequestError(
                            msg, status_code=status_code, retryable=False
                        )

                    self._record_success()
                    digest = compute_sha256(raw_content)
                    evidence_rec: EvidenceRecord | None = None
                    if archive_response:
                        digest, evidence_rec = self.archive_evidence(
                            raw_content,
                            operation=operation,
                            investigation_id=investigation_id,
                            content_type=response.headers.get(
                                "content-type", "application/json"
                            ).split(";")[0],
                            classification=classification,
                            metadata={
                                "http_method": method.upper(),
                                "http_path": path,
                                "status_code": status_code,
                            },
                        )
                    return response, digest, evidence_rec

                is_retryable = status_code in _RETRYABLE_STATUS_CODES
                last_error = ConnectorRequestError(
                    f"Connector {self.connector_id}.{operation} returned HTTP {status_code}",
                    status_code=status_code,
                    retryable=is_retryable,
                )
                if is_retryable and attempt < max_attempts:
                    self._retries_performed += 1
                    delay = min(
                        self._config.backoff_max_seconds,
                        self._config.backoff_base_seconds * (2 ** (attempt - 1)),
                    )
                    if delay > 0.0:
                        await self._sleep_fn(delay)
                    continue

                self._record_failure()
                span.set_attribute("sentinel.connector.error", str(last_error))
                _LOGGER.warning(
                    "integration_request_failed",
                    extra={
                        "connector_id": self.connector_id,
                        "operation": operation,
                        "status_code": status_code,
                        "attempt": attempt,
                    },
                )
                raise last_error

            self._record_failure()
            assert last_error is not None
            raise last_error

    async def health_check(self) -> ConnectorHealth:
        """Return baseline health status derived from circuit breaker state."""
        state = self.circuit_state
        status: ConnectorHealthStatus = (
            "circuit_open"
            if state == CircuitBreakerState.OPEN
            else ("degraded" if state == CircuitBreakerState.HALF_OPEN else "healthy")
        )
        return ConnectorHealth(
            connector_id=self.connector_id,
            integration_type=self.integration_type,
            status=status,
            circuit_state=state,
            consecutive_failures=self._consecutive_failures,
        )
