"""Typed environment configuration with fail-closed security defaults and secret redaction."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Literal

from pydantic import ConfigDict, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

EnvironmentProfile = Literal["dev", "test", "lab", "prod"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

_SECRET_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "database_url",
        "redis_url",
        "openai_api_key",
        "anthropic_api_key",
        "google_api_key",
    }
)


class SentinelSettings(BaseSettings):
    """Application settings for TP-SentinelOS.

    Enforces fail-closed governance defaults and redacts credentials in `repr()`
    and serialized summaries.
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
        case_sensitive=False,
    )

    # Deployment & API
    env: EnvironmentProfile = "dev"
    log_level: LogLevel = "INFO"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)

    # Backing Infrastructure Endpoints
    database_url: SecretStr = Field(
        default=SecretStr("postgresql+asyncpg://sentinel:sentinel_dev@127.0.0.1:5432/sentinelos")
    )
    nats_url: str = "nats://127.0.0.1:4222"
    in_memory_event_bus: bool = False
    redis_url: SecretStr = Field(default=SecretStr("redis://127.0.0.1:6379/0"))
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_seconds: float = Field(default=2.0, gt=0.0, le=10.0)

    # Observability
    otel_service_name: str = "tp-sentinelos"
    otel_service_version: str = "0.1.0"
    otel_exporter_otlp_endpoint: str | None = "http://127.0.0.1:4318"

    # Model Providers (optional secrets; redacted everywhere)
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    google_api_key: SecretStr | None = None
    local_llm_base_url: str = "http://127.0.0.1:11434/v1"

    # Security Governance Controls (fail-closed, non-zero bounded TTLs)
    fail_closed: bool = True
    require_signed_skills: bool = True
    strict_egress_guard: bool = True
    agent_token_ttl_seconds: int = Field(default=300, gt=0, le=900)
    approval_ttl_seconds: int = Field(default=900, gt=0, le=86400)
    execution_grant_ttl_seconds: int = Field(default=120, gt=0, le=300)

    @model_validator(mode="after")
    def _enforce_security_invariants(self) -> SentinelSettings:
        """Reject insecure configuration cliffs and profile-violating combinations."""
        if self.env != "test" and not self.fail_closed:
            msg = f"fail_closed must remain True in '{self.env}' profile"
            raise ValueError(msg)

        if self.env in {"lab", "prod"}:
            if not self.require_signed_skills:
                msg = f"require_signed_skills cannot be disabled in '{self.env}' profile"
                raise ValueError(msg)
            if not self.strict_egress_guard:
                msg = f"strict_egress_guard cannot be disabled in '{self.env}' profile"
                raise ValueError(msg)

        if self.env == "prod":
            db_val = self.database_url.get_secret_value().lower()
            if db_val.startswith("sqlite"):
                msg = "SQLite database_url is not permitted in 'prod' profile"
                raise ValueError(msg)
            if self.in_memory_event_bus:
                msg = "in_memory_event_bus is not permitted in 'prod' profile"
                raise ValueError(msg)

        if not self.opa_url.startswith(("http://", "https://")):
            msg = "opa_url must use http:// or https:// scheme"
            raise ValueError(msg)

        return self

    def safe_summary(self) -> dict[str, Any]:
        """Return a dictionary safe for logging/diagnostics with all secrets masked."""
        data = self.model_dump()
        for field_name in _SECRET_FIELD_NAMES:
            value = getattr(self, field_name)
            data[field_name] = "***REDACTED***" if value is not None else None
        return data

    def __repr__(self) -> str:
        safe = self.safe_summary()
        pairs = ", ".join(f"{k}={v!r}" for k, v in safe.items())
        return f"SentinelSettings({pairs})"

    def __str__(self) -> str:
        return self.__repr__()


class IsolatedSentinelSettings(SentinelSettings):
    """Settings subclass that ignores `.env` files for hermetic unit tests."""

    model_config = ConfigDict(extra="forbid")  # type: ignore[assignment]


@lru_cache(maxsize=1)
def get_settings() -> SentinelSettings:
    """Return cached process-level settings."""
    return SentinelSettings()


def load_settings(**overrides: Any) -> SentinelSettings:
    """Construct a fresh `SentinelSettings` instance with explicit overrides."""
    return SentinelSettings(_env_file=None, **overrides)  # type: ignore[call-arg]
