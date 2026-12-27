"""Typed authorization context, decision contracts, and strictest-outcome merging."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.actions import ExecutionGrant, TrustDecisionOutcome
from core.schemas.evidence import ensure_utc_datetime
from security.approval.models import ApprovalRequest
from security.identity.tokens import DEFAULT_TRUST_AUDIENCE
from security.policy_engine.local_evaluator import PolicyDecision
from security.risk_engine.calculator import RiskAssessment
from security.risk_engine.dimensions import RiskScoringContext

TrustDecisionStage = Literal[
    "identity",
    "prohibited",
    "policy",
    "risk",
    "validation",
    "approval",
    "granted",
]

DECISION_STRICTNESS: dict[TrustDecisionOutcome, int] = {
    "allow": 0,
    "allow_enhanced_log": 1,
    "require_validation": 2,
    "require_approval": 3,
    "deny": 4,
}


def strictest_decision(*outcomes: TrustDecisionOutcome) -> TrustDecisionOutcome:
    """Return the strictest decision across one or more `TrustDecisionOutcome` values.

    Ordering: `allow < allow_enhanced_log < require_validation < require_approval < deny`.
    """
    if not outcomes:
        msg = "strictest_decision requires at least one outcome"
        raise ValueError(msg)
    return max(outcomes, key=lambda item: DECISION_STRICTNESS[item])


class AuthorizationContext(BaseModel):
    """Structured context provided alongside a `ProposedAction` to `TrustEngine`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_type: str = Field(default="investigation", min_length=1, max_length=64)
    expected_audience: str = Field(default=DEFAULT_TRUST_AUDIENCE, min_length=1, max_length=128)
    risk_context: RiskScoringContext = Field(default_factory=RiskScoringContext)
    validation_passed: bool = False
    evidence_summary: str = Field(default="Agent action proposal", min_length=1, max_length=4096)
    evidence_refs: tuple[str, ...] = ()
    required_approvals: int = Field(default=1, ge=1, le=2)
    approval_ttl_seconds: int | None = Field(default=None, gt=0)
    grant_ttl_seconds: int | None = Field(default=None, gt=0, le=300)
    trace_id: str = Field(default="unknown", min_length=1, max_length=64)


class TrustDecision(BaseModel):
    """Immutable deterministic authorization outcome emitted by `TrustEngine`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_id: UUID = Field(default_factory=uuid4)
    outcome: TrustDecisionOutcome
    stage: TrustDecisionStage
    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    tool_id: str = Field(min_length=1, max_length=128)
    target_resource: str = Field(min_length=1, max_length=256)
    reasons: tuple[str, ...] = ()
    policy_decision: PolicyDecision | None = None
    risk_assessment: RiskAssessment | None = None
    grant: ExecutionGrant | None = None
    approval_request: ApprovalRequest | None = None
    audit_event_ids: tuple[str, ...] = ()
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("decided_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @property
    def is_authorized(self) -> bool:
        """Return True iff this decision grants immediate execution with a signed grant."""
        return self.outcome in {"allow", "allow_enhanced_log"} and self.grant is not None

    @property
    def requires_approval(self) -> bool:
        """Return True iff human approval is required and an `ApprovalRequest` was created."""
        return self.outcome == "require_approval" and self.approval_request is not None

    @property
    def requires_validation(self) -> bool:
        """Return True iff secondary deterministic / Digital Twin validation is required."""
        return self.outcome == "require_validation"

    @property
    def is_denied(self) -> bool:
        """Return True iff the action was hard-denied."""
        return self.outcome == "deny"
