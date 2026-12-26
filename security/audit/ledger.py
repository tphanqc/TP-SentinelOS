"""Append-only, tamper-evident SHA-256 hash-chained audit ledger.

Architectural invariants:
- Every security-relevant event is appended sequentially and chained via:
      entry_hash = SHA256(f"{prev_hash}:" + canonical_json(event_fields))
- Genesis record uses `GENESIS_AUDIT_HASH` (64 hex zeros).
- Secret-like keys inside `details` are automatically redacted before hashing
  and persistence so credentials never enter the immutable audit trail.
- Supports both durable async `DatabaseManager` persistence (using the exact same
  chain format as `AuditEventRepository`) and deterministic in-memory storage.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.evidence import canonical_json_bytes, ensure_utc_datetime
from core.storage.db import DatabaseManager
from core.storage.models import AuditEventORM
from core.storage.repositories import GENESIS_AUDIT_HASH, AsyncUnitOfWork

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "credential",
    "vault_token",
)


class AuditEventType(StrEnum):
    """Canonical AgentTrust security audit event types."""

    IDENTITY_ISSUED = "IDENTITY_ISSUED"
    IDENTITY_DELEGATED = "IDENTITY_DELEGATED"
    IDENTITY_REVOKED = "IDENTITY_REVOKED"
    POLICY_EVALUATED = "POLICY_EVALUATED"
    RISK_SCORED = "RISK_SCORED"
    APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
    APPROVAL_DECIDED = "APPROVAL_DECIDED"
    GRANT_MINTED = "GRANT_MINTED"
    GRANT_CONSUMED = "GRANT_CONSUMED"
    ACTION_DENIED = "ACTION_DENIED"
    POLICY_VIOLATION_ATTEMPT = "POLICY_VIOLATION_ATTEMPT"
    EXECUTION_STARTED = "EXECUTION_STARTED"
    EXECUTION_COMPLETED = "EXECUTION_COMPLETED"
    ROLLBACK_TRIGGERED = "ROLLBACK_TRIGGERED"
    SECRET_ACCESSED = "SECRET_ACCESSED"  # noqa: S105


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def sanitize_audit_details(value: Any) -> Any:
    """Recursively redact sensitive keys so secrets never persist in audit rows."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = "***REDACTED***"
            else:
                sanitized[key_str] = sanitize_audit_details(item)
        return sanitized
    if isinstance(value, list):
        return [sanitize_audit_details(elem) for elem in value]
    if isinstance(value, tuple):
        return [sanitize_audit_details(elem) for elem in value]
    return value


def _normalize_timestamp(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


_HEX_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _validate_hex_sha256(value: str) -> str:
    normalized = value.strip().lower()
    if not _HEX_SHA256_PATTERN.match(normalized):
        msg = f"Invalid 64-char hex SHA-256 hash: {value!r}"
        raise ValueError(msg)
    return normalized


def compute_entry_hash(
    prev_hash: str,
    *,
    event_id: str,
    event_type: str,
    actor: str,
    investigation_id: str | None,
    trace_id: str,
    decision: str,
    details: dict[str, Any],
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash chaining this record to `prev_hash`."""
    validated_prev = _validate_hex_sha256(prev_hash)
    ts_utc = _normalize_timestamp(created_at)
    canonical_body = canonical_json_bytes(
        {
            "actor": actor,
            "created_at": ts_utc.isoformat(),
            "decision": decision,
            "details": details,
            "event_id": event_id,
            "event_type": event_type,
            "investigation_id": investigation_id,
            "trace_id": trace_id,
        }
    )
    return hashlib.sha256(
        f"{validated_prev}:".encode("ascii") + canonical_body
    ).hexdigest()


class AuditRecord(BaseModel):
    """Immutable audit ledger entry with cryptographic hash chain links."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=1)
    event_id: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=64)
    actor: str = Field(min_length=1, max_length=128)
    investigation_id: str | None = Field(default=None, max_length=64)
    trace_id: str = Field(min_length=1, max_length=64)
    decision: str = Field(min_length=1, max_length=32)
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str
    created_at: datetime

    @field_validator("prev_hash", "entry_hash")
    @classmethod
    def _validate_hashes(cls, value: str) -> str:
        return _validate_hex_sha256(value)

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(_normalize_timestamp(value))

    @classmethod
    def from_orm(cls, row: AuditEventORM) -> AuditRecord:
        """Convert an `AuditEventORM` row into an immutable `AuditRecord`."""
        return cls(
            seq=row.seq,
            event_id=row.event_id,
            event_type=row.event_type,
            actor=row.actor,
            investigation_id=row.investigation_id,
            trace_id=row.trace_id,
            decision=row.decision,
            details=dict(row.details_json),
            prev_hash=row.prev_hash,
            entry_hash=row.entry_hash,
            created_at=_normalize_timestamp(row.created_at),
        )


class AuditLedger:
    """Append-only hash-chained audit ledger with DB or in-memory persistence.

    Concurrency-safe via an internal `asyncio.Lock` to guarantee strictly linear
    hash chaining without forks.
    """

    def __init__(self, db: DatabaseManager | None = None) -> None:
        self._db = db
        self._records: list[AuditRecord] = []
        self._lock = asyncio.Lock()

    async def append(
        self,
        *,
        event_type: AuditEventType | str,
        actor: str,
        trace_id: str,
        decision: str,
        details: dict[str, Any] | None = None,
        investigation_id: str | UUID | None = None,
        event_id: UUID | None = None,
        created_at: datetime | None = None,
    ) -> AuditRecord:
        """Append a sanitized, hash-chained audit record and return it."""
        event_type_str = event_type.value if isinstance(event_type, AuditEventType) else event_type
        actor_clean = actor.strip()
        trace_clean = trace_id.strip()
        decision_clean = decision.strip()
        if not event_type_str or not actor_clean or not trace_clean or not decision_clean:
            msg = "event_type, actor, trace_id, and decision must all be non-empty"
            raise ValueError(msg)

        sanitized_details: dict[str, Any] = sanitize_audit_details(details or {})
        ts = _normalize_timestamp(created_at or datetime.now(UTC))
        eid = event_id or uuid4()
        inv_str = str(investigation_id) if investigation_id is not None else None

        async with self._lock:
            if self._db is not None:
                async with AsyncUnitOfWork(self._db) as uow:
                    row = await uow.audit.append(
                        event_type=event_type_str,
                        actor=actor_clean,
                        trace_id=trace_clean,
                        decision=decision_clean,
                        details=sanitized_details,
                        investigation_id=inv_str,
                        event_id=eid,
                        created_at=ts,
                    )
                    return AuditRecord.from_orm(row)

            prev_hash = self._records[-1].entry_hash if self._records else GENESIS_AUDIT_HASH
            seq = len(self._records) + 1
            entry_hash = compute_entry_hash(
                prev_hash,
                event_id=str(eid),
                event_type=event_type_str,
                actor=actor_clean,
                investigation_id=inv_str,
                trace_id=trace_clean,
                decision=decision_clean,
                details=sanitized_details,
                created_at=ts,
            )
            record = AuditRecord(
                seq=seq,
                event_id=str(eid),
                event_type=event_type_str,
                actor=actor_clean,
                investigation_id=inv_str,
                trace_id=trace_clean,
                decision=decision_clean,
                details=sanitized_details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                created_at=ts,
            )
            self._records.append(record)
            return record

    async def list_all_ordered(self) -> list[AuditRecord]:
        """Return the complete audit chain ordered by ascending `seq`."""
        if self._db is not None:
            async with AsyncUnitOfWork(self._db) as uow:
                rows = await uow.audit.list_ordered()
                return [AuditRecord.from_orm(row) for row in rows]
        return list(self._records)

    async def list_records(
        self,
        *,
        investigation_id: str | UUID | None = None,
        event_type: AuditEventType | str | None = None,
    ) -> list[AuditRecord]:
        """Query audit records optionally filtered by `investigation_id` or `event_type`."""
        records = await self.list_all_ordered()
        inv_filter = str(investigation_id) if investigation_id is not None else None
        type_filter = (
            event_type.value if isinstance(event_type, AuditEventType) else event_type
        )
        return [
            rec
            for rec in records
            if (inv_filter is None or rec.investigation_id == inv_filter)
            and (type_filter is None or rec.event_type == type_filter)
        ]

    async def get_latest(self) -> AuditRecord | None:
        """Return the most recently appended audit record, or None if empty."""
        if self._db is not None:
            async with AsyncUnitOfWork(self._db) as uow:
                row = await uow.audit.get_latest()
                return AuditRecord.from_orm(row) if row is not None else None
        return self._records[-1] if self._records else None

    async def count(self) -> int:
        """Return total number of records in the audit ledger."""
        return len(await self.list_all_ordered())
