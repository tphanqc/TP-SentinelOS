"""Action proposal vs. cryptographically authorized execution grant contracts.

Architectural invariant:
- Agents may ONLY emit `ProposedAction` objects, which carry zero authority.
- Only `security.trust_engine` may mint `ExecutionGrant` tokens bound to the
  canonical SHA-256 digest of a specific action, parameters, resource, and agent.
- `AuthorizedAction` binds both together and validates exact digest agreement.
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.schemas.evidence import (
    canonical_json_bytes,
    compute_sha256,
    ensure_utc_datetime,
    validate_sha256_digest,
)

ActionMode = Literal["read_only", "privileged_write"]
BlastRadiusScope = Literal[
    "single_host",
    "single_ip",
    "single_user",
    "subnet",
    "service",
    "global",
]
SlaImpactRisk = Literal["low", "medium", "high", "critical"]
ActionEnvironment = Literal["dev", "lab", "staging", "prod"]
TrustDecisionOutcome = Literal[
    "allow",
    "allow_enhanced_log",
    "require_validation",
    "require_approval",
    "deny",
]

MAX_EXECUTION_GRANT_TTL_SECONDS = 300


class BlastRadiusMetadata(BaseModel):
    """Structured impact and reversibility metadata attached to an action proposal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scope_type: BlastRadiusScope
    estimated_affected_assets: int = Field(ge=1)
    reversible: bool
    sla_impact_risk: SlaImpactRisk = "low"


class ProposedAction(BaseModel):
    """Unprivileged action proposal emitted by an agent.

    Carries zero execution authority; must pass through `TrustEngine` to obtain
    an `ExecutionGrant`.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    proposed_by: str = Field(min_length=1, max_length=128)
    tool_id: str = Field(min_length=1, max_length=128)
    mode: ActionMode
    target_resource: str = Field(min_length=1, max_length=256)
    environment: ActionEnvironment = "lab"
    parameters: dict[str, Any] = Field(default_factory=dict)
    blast_radius: BlastRadiusMetadata
    rollback_hint: str = Field(default="", max_length=1024)
    justification: str = Field(min_length=1, max_length=2048)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("tool_id", "target_resource", "proposed_by", "justification")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            msg = "Field cannot be blank"
            raise ValueError(msg)
        return stripped

    @field_validator("created_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _require_rollback_hint_for_writes(self) -> ProposedAction:
        if self.mode == "privileged_write" and not self.rollback_hint.strip():
            msg = "privileged_write actions must include a non-empty rollback_hint"
            raise ValueError(msg)
        return self

    def canonical_digest(self, agent_id: str) -> str:
        """Compute deterministic SHA-256 digest binding tool, target, params, and caller."""
        payload = {
            "agent_id": agent_id,
            "investigation_id": str(self.investigation_id),
            "mode": self.mode,
            "parameters": self.parameters,
            "target_resource": self.target_resource,
            "tool_id": self.tool_id,
        }
        return compute_sha256(canonical_json_bytes(payload))


class ExecutionGrant(BaseModel):
    """Single-use Ed25519-signed execution grant minted exclusively by `TrustEngine`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: UUID = Field(default_factory=uuid4)
    nonce: str = Field(min_length=32, max_length=128)
    action_digest: str
    investigation_id: UUID
    agent_id: str = Field(min_length=1, max_length=128)
    tool_id: str = Field(min_length=1, max_length=128)
    target_resource: str = Field(min_length=1, max_length=256)
    decision: Literal["allow", "allow_enhanced_log"] = "allow"
    approved_by: str = Field(min_length=1, max_length=128)
    issued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    signature: str = Field(min_length=16, max_length=512)
    key_id: str = Field(min_length=1, max_length=128)

    @field_validator("action_digest")
    @classmethod
    def _check_action_digest(cls, value: str) -> str:
        return validate_sha256_digest(value)

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _check_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def _check_lifetime(self) -> ExecutionGrant:
        ttl = (self.expires_at - self.issued_at).total_seconds()
        if ttl <= 0:
            msg = "ExecutionGrant expires_at must be strictly after issued_at"
            raise ValueError(msg)
        if ttl > MAX_EXECUTION_GRANT_TTL_SECONDS:
            msg = f"ExecutionGrant TTL cannot exceed {MAX_EXECUTION_GRANT_TTL_SECONDS}s"
            raise ValueError(msg)
        return self


class AuthorizedAction(BaseModel):
    """Explicitly authorized execution envelope pairing a ProposedAction with its Grant.

    Distinct from `ProposedAction` so untrusted proposals cannot be confused with
    governance-approved actions.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: ProposedAction
    grant: ExecutionGrant

    @model_validator(mode="after")
    def _verify_grant_binding(self) -> AuthorizedAction:
        if self.grant.investigation_id != self.action.investigation_id:
            msg = "ExecutionGrant investigation_id does not match ProposedAction"
            raise ValueError(msg)
        if self.grant.tool_id != self.action.tool_id:
            msg = "ExecutionGrant tool_id does not match ProposedAction"
            raise ValueError(msg)
        if self.grant.target_resource != self.action.target_resource:
            msg = "ExecutionGrant target_resource does not match ProposedAction"
            raise ValueError(msg)
        expected_digest = self.action.canonical_digest(self.grant.agent_id)
        if not hmac.compare_digest(self.grant.action_digest, expected_digest):
            msg = "ExecutionGrant action_digest does not match canonical ProposedAction parameters"
            raise ValueError(msg)
        return self
