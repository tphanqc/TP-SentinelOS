"""Tamper-evident hash-chained audit ledger and verification."""

from core.storage.repositories import GENESIS_AUDIT_HASH
from security.audit.ledger import (
    AuditEventType,
    AuditLedger,
    AuditRecord,
    compute_entry_hash,
    sanitize_audit_details,
)
from security.audit.verifier import (
    AuditTamperDetectedError,
    AuditVerificationResult,
    AuditVerifier,
    verify_chain_integrity,
)

__all__ = [
    "GENESIS_AUDIT_HASH",
    "AuditEventType",
    "AuditLedger",
    "AuditRecord",
    "AuditTamperDetectedError",
    "AuditVerificationResult",
    "AuditVerifier",
    "compute_entry_hash",
    "sanitize_audit_details",
    "verify_chain_integrity",
]
