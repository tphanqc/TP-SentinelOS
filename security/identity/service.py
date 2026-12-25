"""AgentIdentityService issuing, delegating, revoking, and verifying scoped agent JWTs."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import UUID, uuid4

from security.identity.keys import Ed25519KeyManager
from security.identity.tokens import (
    DEFAULT_ISSUER,
    DEFAULT_TRUST_AUDIENCE,
    MAX_TOKEN_TTL_SECONDS,
    ActorClaim,
    AgentIdentityCategory,
    AgentIdentityClaims,
    DelegationViolationError,
    TokenValidationError,
    sign_agent_jwt,
    verify_agent_jwt,
)


class AgentIdentityService:
    """Issues and validates short-lived Ed25519 agent identity & delegation tokens."""

    def __init__(
        self,
        key_manager: Ed25519KeyManager | None = None,
        *,
        issuer: str = DEFAULT_ISSUER,
        default_ttl_seconds: int = 300,
    ) -> None:
        if default_ttl_seconds <= 0 or default_ttl_seconds > MAX_TOKEN_TTL_SECONDS:
            msg = f"default_ttl_seconds must be in 1..{MAX_TOKEN_TTL_SECONDS}"
            raise ValueError(msg)
        self._key_manager = key_manager or Ed25519KeyManager()
        self._issuer = issuer
        self._default_ttl_seconds = default_ttl_seconds
        self._revoked_jtis: set[str] = set()

    @property
    def key_manager(self) -> Ed25519KeyManager:
        return self._key_manager

    @property
    def issuer(self) -> str:
        return self._issuer

    def revoke_token(self, jti: str) -> None:
        """Immediately revoke an individual token by its `jti`."""
        self._revoked_jtis.add(jti)

    def issue_token(
        self,
        *,
        agent_id: str,
        agent_category: AgentIdentityCategory,
        investigation_id: UUID,
        task_id: str,
        scopes: Iterable[str],
        audience: str = DEFAULT_TRUST_AUDIENCE,
        resource_scope: Iterable[str] = (),
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> tuple[str, AgentIdentityClaims]:
        """Mint a fresh short-lived Ed25519 JWT bound to task, investigation, and scopes."""
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0 or ttl > MAX_TOKEN_TTL_SECONDS:
            msg = f"ttl_seconds must be in 1..{MAX_TOKEN_TTL_SECONDS}"
            raise ValueError(msg)

        ts = now or datetime.now(UTC)
        iat = int(ts.timestamp())
        kid, private_key = self._key_manager.get_signing_key()

        claims = AgentIdentityClaims(
            iss=self._issuer,
            sub=agent_id,
            aud=audience,
            iat=iat,
            exp=iat + ttl,
            jti=str(uuid4()),
            kid=kid,
            agent_category=agent_category,
            investigation_id=investigation_id,
            task_id=task_id,
            scopes=tuple(dict.fromkeys(scopes)),
            resource_scope=tuple(dict.fromkeys(resource_scope)),
        )
        token = sign_agent_jwt(claims, private_key)
        return token, claims

    def delegate_token(
        self,
        *,
        parent_token: str,
        child_agent_id: str,
        child_category: AgentIdentityCategory,
        child_task_id: str,
        child_scopes: Iterable[str],
        expected_parent_audience: str = DEFAULT_TRUST_AUDIENCE,
        child_audience: str = DEFAULT_TRUST_AUDIENCE,
        child_resource_scope: Iterable[str] = (),
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> tuple[str, AgentIdentityClaims]:
        """Delegate authority to a child agent while strictly narrowing scopes and lifetime.

        Enforces anti-confused-deputy invariants:
        - `child_scopes` MUST be a subset of `parent.scopes`.
        - `child_resource_scope` MUST narrow `parent.resource_scope` when present.
        - Child token remains bound to `parent.investigation_id` and cannot outlive `parent.exp`.
        """
        ts = now or datetime.now(UTC)
        parent = self.verify_token(
            parent_token,
            expected_audience=expected_parent_audience,
            now=ts,
        )

        requested_scopes = tuple(dict.fromkeys(child_scopes))
        if not requested_scopes:
            msg = "Delegated child_scopes cannot be empty"
            raise DelegationViolationError(msg)

        widened = set(requested_scopes) - set(parent.scopes)
        if widened:
            msg = (
                f"Cannot delegate scopes {sorted(widened)} not held by parent {parent.sub!r}"
            )
            raise DelegationViolationError(msg)

        requested_resources = tuple(dict.fromkeys(child_resource_scope))
        if parent.resource_scope and not requested_resources:
            effective_resources = parent.resource_scope
        else:
            effective_resources = requested_resources

        iat = int(ts.timestamp())
        desired_ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if desired_ttl <= 0 or desired_ttl > MAX_TOKEN_TTL_SECONDS:
            msg = f"ttl_seconds must be in 1..{MAX_TOKEN_TTL_SECONDS}"
            raise ValueError(msg)

        # Child token can NEVER outlive its parent's remaining lifetime
        capped_exp = min(iat + desired_ttl, parent.exp)
        if capped_exp <= iat:
            msg = "Parent token has insufficient remaining lifetime for delegation"
            raise DelegationViolationError(msg)

        kid, private_key = self._key_manager.get_signing_key()
        act_claim = ActorClaim(
            sub=parent.sub,
            scopes=parent.scopes,
            resource_scope=parent.resource_scope,
            act=parent.act,
        )
        claims = AgentIdentityClaims(
            iss=self._issuer,
            sub=child_agent_id,
            aud=child_audience,
            iat=iat,
            exp=capped_exp,
            jti=str(uuid4()),
            kid=kid,
            agent_category=child_category,
            investigation_id=parent.investigation_id,
            task_id=child_task_id,
            scopes=requested_scopes,
            resource_scope=effective_resources,
            act=act_claim,
        )
        token = sign_agent_jwt(claims, private_key)
        return token, claims

    def verify_token(
        self,
        token: str,
        *,
        expected_audience: str = DEFAULT_TRUST_AUDIENCE,
        expected_investigation_id: UUID | None = None,
        required_scopes: Iterable[str] = (),
        now: datetime | None = None,
    ) -> AgentIdentityClaims:
        """Verify signature, revocation status, audience, investigation, and scopes."""
        claims = verify_agent_jwt(
            token,
            self._key_manager,
            expected_audience=expected_audience,
            expected_issuer=self._issuer,
            expected_investigation_id=expected_investigation_id,
            now=now,
        )
        if claims.jti in self._revoked_jtis:
            msg = f"Agent token {claims.jti!r} has been revoked"
            raise TokenValidationError(msg)

        missing_scopes = set(required_scopes) - set(claims.scopes)
        if missing_scopes:
            msg = f"Token missing required scopes: {sorted(missing_scopes)}"
            raise TokenValidationError(msg)

        return claims
