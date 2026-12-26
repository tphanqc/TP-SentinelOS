"""Data models and exceptions for human-in-the-loop approvals and execution grants."""

from __future__ import annotations

import hmac
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.actions import ExecutionGrant, ProposedAction
from core.schemas.evidence import ensure_utc_datetime, validate_sha256_digest
from security.risk_engine.calculator import RiskAssessment

HumanApproverRole = Literal["soc_approver", "platform_admin"]
ValidationStatus = Literal["not_required", "pending", "passed", "failed"]

_FORBIDDEN_APPROVER_PREFIXES: tuple[str, ...] = (
    "agent:",
    "llm:",
    "model:",
    "skill:",
    "workflow:",
)


class ApprovalStatus(StrEnum):
    """Lifecycle states of a human approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class ApprovalError(PermissionError):
    """Base governance error for human approval workflow failures."""


class ApprovalNotFoundError(ApprovalError):
    """Raised when an approval request ID does not exist."""


class ApprovalExpiredError(ApprovalError):
    """Raised when attempting to decide an approval request past its TTL."""


class ApprovalAlreadyFinalizedError(ApprovalError):
    """Raised when attempting to modify an already APPROVED, DENIED, or EXPIRED request."""


class ApproverAuthorizationError(ApprovalError):
    """Raised when an unauthorized principal or duplicate dual-control approver acts."""


class GrantVerificationError(PermissionError):
    """Base error raised when an `ExecutionGrant` fails cryptographic or binding checks."""


class GrantExpiredError(GrantVerificationError):
    """Raised when an `ExecutionGrant` is past its `expires_at` timestamp."""


class GrantTamperError(GrantVerificationError):
    """Raised when execution parameters or target do not match the grant's `action_digest`."""


class GrantReplayError(GrantVerificationError):
    """Raised when a single-use `ExecutionGrant` nonce is replayed."""


class HumanApprover(BaseModel):
    """Authenticated human operator authorized to approve or deny privileged actions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_id: str = Field(min_length=1, max_length=128)
    role: HumanApproverRole
    display_name: str = Field(default="", max_length=128)

    @field_validator("principal_id")
    @classmethod
    def _reject_non_human_principals(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "principal_id cannot be blank"
            raise ValueError(msg)
        lowered = stripped.lower()
        if lowered.startswith(_FORBIDDEN_APPROVER_PREFIXES):
            msg = f"Non-human principal {stripped!r} cannot approve privileged actions"
            raise ValueError(msg)
        return stripped


class ApprovalDecisionRecord(BaseModel):
    """Immutable record of a single human approver's decision on an approval request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approver_id: str = Field(min_length=1, max_length=128)
    approver_role: HumanApproverRole
    decision: Literal["APPROVED", "DENIED"]
    comment: str = Field(default="", max_length=1024)
    decided_at: datetime

    @field_validator("decided_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class ApprovalRequest(BaseModel):
    """Immutable snapshot of a human-in-the-loop approval request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    action: ProposedAction
    action_digest: str
    risk_assessment: RiskAssessment
    evidence_summary: str = Field(min_length=1, max_length=4096)
    evidence_refs: tuple[str, ...] = ()
    rollback_plan: str = Field(default="", max_length=2048)
    validation_status: ValidationStatus = "not_required"
    required_approvals: int = Field(default=1, ge=1, le=2)
    decisions: tuple[ApprovalDecisionRecord, ...] = ()
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: datetime
    expires_at: datetime
    grant: ExecutionGrant | None = None

    @field_validator("action_digest")
    @classmethod
    def _validate_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("created_at", "expires_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _enforce_invariants(self) -> ApprovalRequest:
        if self.expires_at <= self.created_at:
            msg = "ApprovalRequest expires_at must be strictly after created_at"
            raise ValueError(msg)
        if self.action.investigation_id != self.investigation_id:
            msg = "ApprovalRequest investigation_id must match ProposedAction.investigation_id"
            raise ValueError(msg)
        expected = self.action.canonical_digest(self.agent_id)
        if not hmac.compare_digest(self.action_digest, expected):
            msg = "ApprovalRequest action_digest does not match canonical ProposedAction digest"
            raise ValueError(msg)
        if self.action.mode == "privileged_write" and not self.rollback_plan.strip():
            msg = "Privileged write approval requests must include a non-empty rollback_plan"
            raise ValueError(msg)
        return self
