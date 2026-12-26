"""Human-in-the-loop approval service and Ed25519 single-use ExecutionGrant issuer/verifier.

Architectural invariants:
- Only authenticated human principals (`soc_approver`, `platform_admin`) may decide
  human approval requests; agents cannot self-approve.
- Dual-control mode requires two distinct human principals before minting a grant.
- Every `ExecutionGrant` is signed with hardcoded Ed25519 (`Ed25519KeyManager`),
  bound to the canonical SHA-256 digest of `(tool_id, parameters, target_resource,
  investigation_id, agent_id)`, carries a 256-bit one-time nonce, and has a strict
  TTL (`<= 300s`).
- `verify_and_consume_grant()` atomically consumes the nonce and performs constant-time
  digest comparison, blocking replay attacks and post-approval parameter tampering.
"""

from __future__ import annotations

import base64
import hmac
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature

from core.schemas.actions import (
    MAX_EXECUTION_GRANT_TTL_SECONDS,
    AuthorizedAction,
    ExecutionGrant,
    ProposedAction,
)
from core.schemas.evidence import canonical_json_bytes
from security.approval.models import (
    ApprovalAlreadyFinalizedError,
    ApprovalDecisionRecord,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalRequest,
    ApprovalStatus,
    ApproverAuthorizationError,
    GrantExpiredError,
    GrantReplayError,
    GrantTamperError,
    GrantVerificationError,
    HumanApprover,
    ValidationStatus,
)
from security.approval.nonce_store import InMemoryNonceStore, NonceStore
from security.audit.ledger import AuditEventType, AuditLedger
from security.identity.keys import Ed25519KeyManager, KeyManagementError
from security.risk_engine.calculator import RiskAssessment

DEFAULT_APPROVAL_TTL_SECONDS = 900
DEFAULT_GRANT_TTL_SECONDS = 120


def canonical_grant_signing_payload(
    *,
    grant_id: UUID,
    nonce: str,
    action_digest: str,
    investigation_id: UUID,
    agent_id: str,
    tool_id: str,
    target_resource: str,
    decision: Literal["allow", "allow_enhanced_log"],
    approved_by: str,
    issued_at: datetime,
    expires_at: datetime,
    key_id: str,
) -> bytes:
    """Build deterministic canonical JSON bytes signed by Ed25519 for an ExecutionGrant."""
    return canonical_json_bytes(
        {
            "action_digest": action_digest,
            "agent_id": agent_id,
            "approved_by": approved_by,
            "decision": decision,
            "expires_at": expires_at.astimezone(UTC).isoformat(),
            "grant_id": str(grant_id),
            "investigation_id": str(investigation_id),
            "issued_at": issued_at.astimezone(UTC).isoformat(),
            "key_id": key_id,
            "nonce": nonce,
            "target_resource": target_resource,
            "tool_id": tool_id,
        }
    )


def _encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_b64url(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class ApprovalService:
    """Manages approval requests, dual-control decisions, and single-use ExecutionGrants."""

    def __init__(
        self,
        *,
        key_manager: Ed25519KeyManager | None = None,
        nonce_store: NonceStore | None = None,
        audit_ledger: AuditLedger | None = None,
        default_approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        default_grant_ttl_seconds: int = DEFAULT_GRANT_TTL_SECONDS,
    ) -> None:
        if default_approval_ttl_seconds <= 0:
            msg = "default_approval_ttl_seconds must be positive"
            raise ValueError(msg)
        if (
            default_grant_ttl_seconds <= 0
            or default_grant_ttl_seconds > MAX_EXECUTION_GRANT_TTL_SECONDS
        ):
            msg = f"default_grant_ttl_seconds must be in 1..{MAX_EXECUTION_GRANT_TTL_SECONDS}"
            raise ValueError(msg)

        self._key_manager = key_manager or Ed25519KeyManager()
        self._nonce_store: NonceStore = nonce_store or InMemoryNonceStore()
        self._audit_ledger = audit_ledger
        self._default_approval_ttl_seconds = default_approval_ttl_seconds
        self._default_grant_ttl_seconds = default_grant_ttl_seconds
        self._requests: dict[UUID, ApprovalRequest] = {}

    @property
    def key_manager(self) -> Ed25519KeyManager:
        """Return the Ed25519 key manager used for signing execution grants."""
        return self._key_manager

    @property
    def nonce_store(self) -> NonceStore:
        """Return the single-use anti-replay nonce store."""
        return self._nonce_store

    def mint_execution_grant(
        self,
        *,
        action: ProposedAction,
        agent_id: str,
        approved_by: str,
        decision: Literal["allow", "allow_enhanced_log"] = "allow",
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> ExecutionGrant:
        """Mint a fresh Ed25519-signed single-use `ExecutionGrant` bound to `action`."""
        ttl = self._default_grant_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0 or ttl > MAX_EXECUTION_GRANT_TTL_SECONDS:
            msg = f"ExecutionGrant ttl_seconds must be in 1..{MAX_EXECUTION_GRANT_TTL_SECONDS}"
            raise ValueError(msg)

        ts = (now or datetime.now(UTC)).astimezone(UTC)
        expires_at = ts + timedelta(seconds=ttl)
        grant_id = uuid4()
        nonce = secrets.token_hex(32)  # 256-bit cryptographically random nonce
        action_digest = action.canonical_digest(agent_id)
        key_id, private_key = self._key_manager.get_signing_key()

        signing_payload = canonical_grant_signing_payload(
            grant_id=grant_id,
            nonce=nonce,
            action_digest=action_digest,
            investigation_id=action.investigation_id,
            agent_id=agent_id,
            tool_id=action.tool_id,
            target_resource=action.target_resource,
            decision=decision,
            approved_by=approved_by,
            issued_at=ts,
            expires_at=expires_at,
            key_id=key_id,
        )
        signature = _encode_b64url(private_key.sign(signing_payload))

        return ExecutionGrant(
            grant_id=grant_id,
            nonce=nonce,
            action_digest=action_digest,
            investigation_id=action.investigation_id,
            agent_id=agent_id,
            tool_id=action.tool_id,
            target_resource=action.target_resource,
            decision=decision,
            approved_by=approved_by,
            issued_at=ts,
            expires_at=expires_at,
            signature=signature,
            key_id=key_id,
        )

    async def create_request(
        self,
        *,
        action: ProposedAction,
        agent_id: str,
        risk_assessment: RiskAssessment,
        evidence_summary: str,
        evidence_refs: Iterable[str] = (),
        rollback_plan: str | None = None,
        validation_status: ValidationStatus = "not_required",
        required_approvals: int = 1,
        ttl_seconds: int | None = None,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> ApprovalRequest:
        """Create and persist a pending human approval request with full risk breakdown."""
        ttl = self._default_approval_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0:
            msg = "Approval ttl_seconds must be positive"
            raise ValueError(msg)

        ts = (now or datetime.now(UTC)).astimezone(UTC)
        plan = rollback_plan if rollback_plan is not None else action.rollback_hint
        digest = action.canonical_digest(agent_id)

        request = ApprovalRequest(
            investigation_id=action.investigation_id,
            agent_id=agent_id,
            action=action,
            action_digest=digest,
            risk_assessment=risk_assessment,
            evidence_summary=evidence_summary,
            evidence_refs=tuple(evidence_refs),
            rollback_plan=plan,
            validation_status=validation_status,
            required_approvals=required_approvals,
            status=ApprovalStatus.PENDING,
            created_at=ts,
            expires_at=ts + timedelta(seconds=ttl),
        )
        self._requests[request.approval_id] = request

        if self._audit_ledger is not None:
            await self._audit_ledger.append(
                event_type=AuditEventType.APPROVAL_REQUESTED,
                actor=agent_id,
                trace_id=trace_id,
                decision="require_approval",
                investigation_id=action.investigation_id,
                details={
                    "approval_id": str(request.approval_id),
                    "tool_id": action.tool_id,
                    "target_resource": action.target_resource,
                    "action_digest": digest,
                    "composite_risk": risk_assessment.composite_score,
                    "risk_breakdown": {
                        "I": risk_assessment.impact.score,
                        "B": risk_assessment.blast_radius.score,
                        "S": risk_assessment.sensitivity.score,
                        "U": risk_assessment.uncertainty.score,
                        "C": risk_assessment.contextual_risk.score,
                    },
                    "required_approvals": required_approvals,
                    "expires_at": request.expires_at.isoformat(),
                },
            )
        return request

    async def approve(
        self,
        approval_id: UUID,
        *,
        approver: HumanApprover,
        comment: str = "",
        grant_ttl_seconds: int | None = None,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> ApprovalRequest:
        """Record a human approval decision; mint a single-use ExecutionGrant once quorum meets."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        request = self._get_mutable_pending(approval_id, ts)

        # Dual-control invariant: same approver cannot satisfy two distinct approval slots
        prior_approvers = {d.approver_id for d in request.decisions if d.decision == "APPROVED"}
        if approver.principal_id in prior_approvers:
            msg = (
                f"Approver '{approver.principal_id}' has already approved request "
                f"{approval_id}; dual control requires a distinct second approver"
            )
            raise ApproverAuthorizationError(msg)

        decision_rec = ApprovalDecisionRecord(
            approver_id=approver.principal_id,
            approver_role=approver.role,
            decision="APPROVED",
            comment=comment,
            decided_at=ts,
        )
        updated_decisions = (*request.decisions, decision_rec)
        approved_ids = [d.approver_id for d in updated_decisions if d.decision == "APPROVED"]

        if len(approved_ids) < request.required_approvals:
            partial = request.model_copy(update={"decisions": updated_decisions})
            self._requests[approval_id] = partial
            if self._audit_ledger is not None:
                await self._audit_ledger.append(
                    event_type=AuditEventType.APPROVAL_DECIDED,
                    actor=approver.principal_id,
                    trace_id=trace_id,
                    decision="pending_quorum",
                    investigation_id=request.investigation_id,
                    details={
                        "approval_id": str(approval_id),
                        "approver_role": approver.role,
                        "approvals_recorded": len(approved_ids),
                        "required_approvals": request.required_approvals,
                    },
                )
            return partial

        approved_by = ",".join(approved_ids)
        grant = self.mint_execution_grant(
            action=request.action,
            agent_id=request.agent_id,
            approved_by=approved_by,
            decision="allow_enhanced_log",
            ttl_seconds=grant_ttl_seconds,
            now=ts,
        )
        finalized = request.model_copy(
            update={
                "decisions": updated_decisions,
                "status": ApprovalStatus.APPROVED,
                "grant": grant,
            }
        )
        self._requests[approval_id] = finalized

        if self._audit_ledger is not None:
            await self._audit_ledger.append(
                event_type=AuditEventType.APPROVAL_DECIDED,
                actor=approver.principal_id,
                trace_id=trace_id,
                decision="allow",
                investigation_id=request.investigation_id,
                details={
                    "approval_id": str(approval_id),
                    "approver_role": approver.role,
                    "approved_by": approved_by,
                    "comment": comment,
                },
            )
            await self._audit_ledger.append(
                event_type=AuditEventType.GRANT_MINTED,
                actor="security:approval_service",
                trace_id=trace_id,
                decision="allow_enhanced_log",
                investigation_id=request.investigation_id,
                details={
                    "grant_id": str(grant.grant_id),
                    "approval_id": str(approval_id),
                    "action_digest": grant.action_digest,
                    "approved_by": approved_by,
                    "expires_at": grant.expires_at.isoformat(),
                },
            )
        return finalized

    async def deny(
        self,
        approval_id: UUID,
        *,
        approver: HumanApprover,
        comment: str = "",
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> ApprovalRequest:
        """Record a human denial, finalizing the approval request with no ExecutionGrant."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        request = self._get_mutable_pending(approval_id, ts)

        decision_rec = ApprovalDecisionRecord(
            approver_id=approver.principal_id,
            approver_role=approver.role,
            decision="DENIED",
            comment=comment,
            decided_at=ts,
        )
        finalized = request.model_copy(
            update={
                "decisions": (*request.decisions, decision_rec),
                "status": ApprovalStatus.DENIED,
                "grant": None,
            }
        )
        self._requests[approval_id] = finalized

        if self._audit_ledger is not None:
            await self._audit_ledger.append(
                event_type=AuditEventType.APPROVAL_DECIDED,
                actor=approver.principal_id,
                trace_id=trace_id,
                decision="deny",
                investigation_id=request.investigation_id,
                details={
                    "approval_id": str(approval_id),
                    "approver_role": approver.role,
                    "comment": comment,
                },
            )
        return finalized

    async def verify_and_consume_grant(
        self,
        grant: ExecutionGrant,
        action: ProposedAction,
        *,
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> AuthorizedAction:
        """Verify Ed25519 signature, TTL, parameter digest, and consume single-use nonce.

        Blocks:
        - Expired grants (`GrantExpiredError`)
        - Post-approval parameter or target tampering (`GrantTamperError`)
        - Forged signatures or revoked keys (`GrantVerificationError`)
        - Replay of previously consumed grants (`GrantReplayError`)
        """
        ts = (now or datetime.now(UTC)).astimezone(UTC)

        # 1. Expiration check
        if ts > grant.expires_at:
            await self._audit_violation(
                actor=grant.agent_id,
                trace_id=trace_id,
                investigation_id=action.investigation_id,
                reason="ExecutionGrant expired",
                grant=grant,
            )
            msg = f"ExecutionGrant {grant.grant_id} expired at {grant.expires_at.isoformat()}"
            raise GrantExpiredError(msg)

        # 2. Binding & parameter digest integrity check (constant-time)
        expected_digest = action.canonical_digest(grant.agent_id)
        if (
            grant.investigation_id != action.investigation_id
            or grant.tool_id != action.tool_id
            or grant.target_resource != action.target_resource
            or not hmac.compare_digest(grant.action_digest, expected_digest)
        ):
            await self._audit_violation(
                actor=grant.agent_id,
                trace_id=trace_id,
                investigation_id=action.investigation_id,
                reason="ExecutionGrant action_digest or binding mismatch (parameter tamper)",
                grant=grant,
            )
            msg = (
                f"ExecutionGrant {grant.grant_id} does not match ProposedAction parameters "
                "or target resource"
            )
            raise GrantTamperError(msg)

        # 3. Hardcoded Ed25519 signature verification
        try:
            public_key = self._key_manager.get_verification_key(grant.key_id, now=ts)
            signing_payload = canonical_grant_signing_payload(
                grant_id=grant.grant_id,
                nonce=grant.nonce,
                action_digest=grant.action_digest,
                investigation_id=grant.investigation_id,
                agent_id=grant.agent_id,
                tool_id=grant.tool_id,
                target_resource=grant.target_resource,
                decision=grant.decision,
                approved_by=grant.approved_by,
                issued_at=grant.issued_at,
                expires_at=grant.expires_at,
                key_id=grant.key_id,
            )
            sig_bytes = _decode_b64url(grant.signature)
            public_key.verify(sig_bytes, signing_payload)
        except (KeyManagementError, InvalidSignature, ValueError) as exc:
            await self._audit_violation(
                actor=grant.agent_id,
                trace_id=trace_id,
                investigation_id=action.investigation_id,
                reason=f"ExecutionGrant cryptographic verification failed: {exc}",
                grant=grant,
            )
            msg = f"ExecutionGrant {grant.grant_id} signature verification failed: {exc}"
            raise GrantVerificationError(msg) from exc

        # 4. Atomic single-use nonce consumption (anti-replay)
        consumed = await self._nonce_store.consume(
            grant.nonce,
            expires_at=grant.expires_at,
            now=ts,
        )
        if not consumed:
            await self._audit_violation(
                actor=grant.agent_id,
                trace_id=trace_id,
                investigation_id=action.investigation_id,
                reason="ExecutionGrant single-use nonce replay detected",
                grant=grant,
            )
            msg = f"ExecutionGrant {grant.grant_id} has already been consumed (replay blocked)"
            raise GrantReplayError(msg)

        authorized = AuthorizedAction(action=action, grant=grant)
        if self._audit_ledger is not None:
            await self._audit_ledger.append(
                event_type=AuditEventType.GRANT_CONSUMED,
                actor=grant.agent_id,
                trace_id=trace_id,
                decision=grant.decision,
                investigation_id=action.investigation_id,
                details={
                    "grant_id": str(grant.grant_id),
                    "tool_id": action.tool_id,
                    "target_resource": action.target_resource,
                    "action_digest": grant.action_digest,
                    "approved_by": grant.approved_by,
                },
            )
        return authorized

    def get_request(
        self,
        approval_id: UUID,
        *,
        now: datetime | None = None,
    ) -> ApprovalRequest | None:
        """Return an approval request, lazily marking it EXPIRED if past `expires_at`."""
        req = self._requests.get(approval_id)
        if req is None:
            return None
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        if req.status == ApprovalStatus.PENDING and ts > req.expires_at:
            expired = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._requests[approval_id] = expired
            return expired
        return req

    def list_pending(self, *, now: datetime | None = None) -> list[ApprovalRequest]:
        """List all currently active PENDING (unexpired) approval requests."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        pending: list[ApprovalRequest] = []
        for aid in list(self._requests):
            req = self.get_request(aid, now=ts)
            if req is not None and req.status == ApprovalStatus.PENDING:
                pending.append(req)
        return sorted(pending, key=lambda r: r.created_at)

    def list_for_investigation(
        self,
        investigation_id: UUID,
        *,
        now: datetime | None = None,
    ) -> list[ApprovalRequest]:
        """List all approval requests associated with `investigation_id`."""
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        items: list[ApprovalRequest] = []
        for aid in list(self._requests):
            req = self.get_request(aid, now=ts)
            if req is not None and req.investigation_id == investigation_id:
                items.append(req)
        return sorted(items, key=lambda r: r.created_at)

    def _get_mutable_pending(self, approval_id: UUID, now: datetime) -> ApprovalRequest:
        req = self._requests.get(approval_id)
        if req is None:
            msg = f"Approval request not found: {approval_id}"
            raise ApprovalNotFoundError(msg)
        if req.status != ApprovalStatus.PENDING:
            msg = f"Approval request {approval_id} is already finalized ({req.status.value})"
            raise ApprovalAlreadyFinalizedError(msg)
        if now > req.expires_at:
            expired = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._requests[approval_id] = expired
            msg = f"Approval request {approval_id} expired at {req.expires_at.isoformat()}"
            raise ApprovalExpiredError(msg)
        return req

    async def _audit_violation(
        self,
        *,
        actor: str,
        trace_id: str,
        investigation_id: UUID,
        reason: str,
        grant: ExecutionGrant,
    ) -> None:
        if self._audit_ledger is None:
            return
        await self._audit_ledger.append(
            event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
            actor=actor,
            trace_id=trace_id,
            decision="deny",
            investigation_id=investigation_id,
            details={
                "grant_id": str(grant.grant_id),
                "tool_id": grant.tool_id,
                "target_resource": grant.target_resource,
                "reason": reason,
            },
        )
