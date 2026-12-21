"""Content-addressed evidence schemas and canonical SHA-256 digest helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

SHA256_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")

DataClassification = Literal["public", "internal", "confidential", "restricted"]


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible object deterministically for hashing and signing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")


def compute_sha256(data: bytes | str) -> str:
    """Compute a normalized `sha256:<64-lowercase-hex>` content digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def validate_sha256_digest(value: str) -> str:
    """Validate that `value` is a canonical `sha256:<64-lowercase-hex>` digest."""
    normalized = value.strip().lower()
    if not SHA256_PATTERN.match(normalized):
        msg = f"Invalid SHA-256 digest format (expected 'sha256:<64 hex chars>'): {value!r}"
        raise ValueError(msg)
    return normalized


def ensure_utc_datetime(value: datetime) -> datetime:
    """Require timezone-aware datetimes and normalize to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        msg = "Datetime must be timezone-aware"
        raise ValueError(msg)
    return value.astimezone(UTC)


class EvidenceRef(BaseModel):
    """Lightweight immutable citation pointing to a content-addressed evidence artifact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    digest: str
    source_tool: str = Field(min_length=1, max_length=128)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    description: str = Field(default="", max_length=512)

    @field_validator("digest")
    @classmethod
    def _check_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("collected_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class EvidenceRecord(BaseModel):
    """Full immutable provenance record stored in the content-addressed EvidenceStore."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    digest: str
    investigation_id: UUID
    content_type: str = Field(min_length=1, max_length=128)
    byte_size: int = Field(ge=0)
    source_tool: str = Field(min_length=1, max_length=128)
    collected_by: str = Field(min_length=1, max_length=128)
    classification: DataClassification = "internal"
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("digest")
    @classmethod
    def _check_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("collected_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    def verify_payload(self, raw_bytes: bytes) -> bool:
        """Verify raw artifact bytes match this record's SHA-256 digest in constant time."""
        actual = compute_sha256(raw_bytes)
        return hmac.compare_digest(actual, self.digest) and len(raw_bytes) == self.byte_size
