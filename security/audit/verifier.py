"""Tamper-evident hash chain verification for the AgentTrust audit ledger."""

from __future__ import annotations

import hmac
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from core.storage.repositories import GENESIS_AUDIT_HASH
from security.audit.ledger import AuditLedger, AuditRecord, compute_entry_hash


class AuditTamperDetectedError(Exception):
    """Raised when audit chain verification detects mutation, deletion, or reordering."""

    def __init__(
        self,
        reason: str,
        *,
        seq: int | None = None,
        expected_hash: str | None = None,
        actual_hash: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.seq = seq
        self.expected_hash = expected_hash
        self.actual_hash = actual_hash


class AuditVerificationResult(BaseModel):
    """Structured result of verifying an audit ledger hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_count: int = Field(ge=0)
    head_hash: str
    first_tampered_seq: int | None = None
    reason: str = ""


def _fail_verification(
    *,
    checked_count: int,
    head_hash: str,
    seq: int | None,
    reason: str,
    expected_hash: str | None = None,
    actual_hash: str | None = None,
    raise_on_tamper: bool,
) -> AuditVerificationResult:
    if raise_on_tamper:
        raise AuditTamperDetectedError(
            reason,
            seq=seq,
            expected_hash=expected_hash,
            actual_hash=actual_hash,
        )
    return AuditVerificationResult(
        valid=False,
        checked_count=checked_count,
        head_hash=head_hash,
        first_tampered_seq=seq,
        reason=reason,
    )


def verify_chain_integrity(
    records: Sequence[AuditRecord],
    *,
    expected_tail_hash: str | None = None,
    expected_count: int | None = None,
    raise_on_tamper: bool = False,
) -> AuditVerificationResult:
    """Verify hash-chain integrity across an ordered sequence of `AuditRecord` entries.

    Detects:
    - Any mutated field inside a record (recomputed `entry_hash` mismatch).
    - Any deleted record (contiguous `seq` gap or broken `prev_hash` link).
    - Any reordered or substituted record (`seq` or `prev_hash` mismatch).
    - Tail truncation or replacement when `expected_count` or `expected_tail_hash` is given.
    """
    expected_prev_hash = GENESIS_AUDIT_HASH

    for index, record in enumerate(records):
        expected_seq = index + 1
        if record.seq != expected_seq:
            return _fail_verification(
                checked_count=index,
                head_hash=expected_prev_hash,
                seq=record.seq,
                reason=(
                    f"Audit sequence gap or reorder detected at position {expected_seq}: "
                    f"got seq={record.seq}"
                ),
                raise_on_tamper=raise_on_tamper,
            )

        if not hmac.compare_digest(record.prev_hash, expected_prev_hash):
            return _fail_verification(
                checked_count=index,
                head_hash=expected_prev_hash,
                seq=record.seq,
                reason=(
                    f"Broken prev_hash link at seq={record.seq}: "
                    "possible deleted, inserted, or reordered audit row"
                ),
                expected_hash=expected_prev_hash,
                actual_hash=record.prev_hash,
                raise_on_tamper=raise_on_tamper,
            )

        recomputed_hash = compute_entry_hash(
            record.prev_hash,
            event_id=record.event_id,
            event_type=record.event_type,
            actor=record.actor,
            investigation_id=record.investigation_id,
            trace_id=record.trace_id,
            decision=record.decision,
            details=record.details,
            created_at=record.created_at,
        )
        if not hmac.compare_digest(record.entry_hash, recomputed_hash):
            return _fail_verification(
                checked_count=index,
                head_hash=expected_prev_hash,
                seq=record.seq,
                reason=f"Content tamper detected at seq={record.seq}: entry_hash mismatch",
                expected_hash=recomputed_hash,
                actual_hash=record.entry_hash,
                raise_on_tamper=raise_on_tamper,
            )

        expected_prev_hash = record.entry_hash

    total = len(records)
    if expected_count is not None and total != expected_count:
        return _fail_verification(
            checked_count=total,
            head_hash=expected_prev_hash,
            seq=expected_count,
            reason=f"Audit chain length mismatch: expected {expected_count} rows, found {total}",
            raise_on_tamper=raise_on_tamper,
        )

    if expected_tail_hash is not None and not hmac.compare_digest(
        expected_prev_hash, expected_tail_hash
    ):
        return _fail_verification(
            checked_count=total,
            head_hash=expected_prev_hash,
            seq=total if total > 0 else 1,
            reason="Audit chain tail hash mismatch: possible tail truncation or substitution",
            expected_hash=expected_tail_hash,
            actual_hash=expected_prev_hash,
            raise_on_tamper=raise_on_tamper,
        )

    return AuditVerificationResult(
        valid=True,
        checked_count=total,
        head_hash=expected_prev_hash,
        first_tampered_seq=None,
        reason="Audit hash chain verified intact",
    )


class AuditVerifier:
    """Async verifier operating directly on an `AuditLedger` instance."""

    def __init__(self, ledger: AuditLedger) -> None:
        self._ledger = ledger

    async def verify_chain(
        self,
        *,
        expected_tail_hash: str | None = None,
        expected_count: int | None = None,
        raise_on_tamper: bool = False,
    ) -> AuditVerificationResult:
        """Load all audit records in sequence order and verify cryptographic integrity."""
        records = await self._ledger.list_all_ordered()
        return verify_chain_integrity(
            records,
            expected_tail_hash=expected_tail_hash,
            expected_count=expected_count,
            raise_on_tamper=raise_on_tamper,
        )
