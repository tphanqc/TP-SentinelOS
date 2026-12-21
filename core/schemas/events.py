"""Normalized security event, IOC, and asset reference schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.evidence import ensure_utc_datetime, validate_sha256_digest

EventSeverity = Literal["info", "low", "medium", "high", "critical"]
IOCType = Literal["ip", "domain", "url", "file_hash", "cve", "user", "process"]
TrafficDirection = Literal["inbound", "outbound", "lateral", "host", "unknown"]
AssetType = Literal[
    "host",
    "server",
    "network_segment",
    "firewall",
    "user",
    "cloud_resource",
    "service",
]
DeploymentEnv = Literal["dev", "lab", "staging", "prod"]


class IndicatorOfCompromise(BaseModel):
    """Normalized threat indicator extracted from telemetry or alerts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ioc_type: IOCType
    value: str = Field(min_length=1, max_length=512)
    direction: TrafficDirection = "unknown"

    @field_validator("value")
    @classmethod
    def _normalize_value(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "IOC value cannot be blank"
            raise ValueError(msg)
        return stripped


class AssetRef(BaseModel):
    """Reference to an infrastructure or identity asset implicated in an event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = Field(min_length=1, max_length=256)
    asset_type: AssetType
    hostname: str | None = Field(default=None, max_length=256)
    ip_address: str | None = Field(default=None, max_length=64)
    environment: DeploymentEnv = "lab"


class SecurityEvent(BaseModel):
    """Normalized security event ingested from SIEM, IDS, NDR, EDR, or TI connectors."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID = Field(default_factory=uuid4)
    source_integration: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    severity: EventSeverity
    raw_payload_hash: str
    indicators: tuple[IndicatorOfCompromise, ...] = ()
    assets: tuple[AssetRef, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    occurred_at: datetime
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    summary: str = Field(default="", max_length=2048)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("raw_payload_hash")
    @classmethod
    def _check_raw_payload_hash(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("occurred_at", "ingested_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)
