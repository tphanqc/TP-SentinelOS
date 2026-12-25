"""Hardcoded-EdDSA OAuth 2.1 agent JWT signing, verification, and delegation narrowing."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from security.identity.keys import Ed25519KeyManager, KeyManagementError

DEFAULT_ISSUER = "tp-sentinelos.trust"
DEFAULT_TRUST_AUDIENCE = "sentinel.trust"
MAX_TOKEN_TTL_SECONDS = 900

AgentIdentityCategory = Literal["control", "specialist", "execution"]

_AGENT_SUB_RE = re.compile(r"^agent:(control|specialist|execution):[a-z0-9_]+$")
_AUDIENCE_RE = re.compile(r"^(sentinel\.trust|mcp:[a-z0-9_.-]+)$")


class TokenValidationError(PermissionError):
    """Base error raised when an agent identity JWT fails verification."""


class TokenExpiredError(TokenValidationError):
    """Raised when an agent identity JWT has expired."""


class TokenAudienceError(TokenValidationError):
    """Raised when a JWT audience claim does not match the expected service/MCP gateway."""


class DelegationViolationError(TokenValidationError):
    """Raised when a delegation (`act`) chain widens permissions or breaks scope narrowing."""


class ActorClaim(BaseModel):
    """OAuth 2.1 `act` delegation link capturing the delegating parent agent and its scopes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sub: str
    scopes: tuple[str, ...] = Field(min_length=1)
    resource_scope: tuple[str, ...] = ()
    act: ActorClaim | None = None

    @field_validator("sub")
    @classmethod
    def _validate_sub(cls, value: str) -> str:
        if not _AGENT_SUB_RE.match(value):
            msg = f"Invalid actor sub format: {value!r}"
            raise ValueError(msg)
        return value


ActorClaim.model_rebuild()


def _validate_delegation_narrowing(
    child_scopes: tuple[str, ...],
    child_resources: tuple[str, ...],
    parent: ActorClaim,
) -> None:
    """Recursively verify every delegation hop strictly narrows (never widens) authority."""
    parent_scope_set = set(parent.scopes)
    widened_scopes = set(child_scopes) - parent_scope_set
    if widened_scopes:
        msg = (
            f"Delegation scope widening forbidden: child requested {sorted(widened_scopes)} "
            f"outside delegating actor {parent.sub!r} scopes"
        )
        raise DelegationViolationError(msg)

    if parent.resource_scope:
        parent_res_set = set(parent.resource_scope)
        if not child_resources:
            msg = (
                f"Delegation cannot drop resource_scope constraints inherited from {parent.sub!r}"
            )
            raise DelegationViolationError(msg)
        widened_res = set(child_resources) - parent_res_set
        if widened_res:
            msg = (
                f"Delegation resource_scope widening forbidden: {sorted(widened_res)} "
                f"outside delegating actor {parent.sub!r} resources"
            )
            raise DelegationViolationError(msg)

    if parent.act is not None:
        _validate_delegation_narrowing(parent.scopes, parent.resource_scope, parent.act)


class AgentIdentityClaims(BaseModel):
    """Validated OAuth 2.1 / Ed25519 JWT claims for a scoped TP-SentinelOS agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    iss: str = Field(min_length=1, max_length=128)
    sub: str
    aud: str
    iat: int = Field(gt=0)
    exp: int = Field(gt=0)
    jti: str = Field(min_length=8, max_length=128)
    kid: str = Field(min_length=1, max_length=128)
    agent_category: AgentIdentityCategory
    investigation_id: UUID
    task_id: str = Field(min_length=1, max_length=128)
    scopes: tuple[str, ...] = Field(min_length=1)
    resource_scope: tuple[str, ...] = ()
    act: ActorClaim | None = None

    @field_validator("sub")
    @classmethod
    def _validate_sub(cls, value: str) -> str:
        if not _AGENT_SUB_RE.match(value):
            msg = f"Invalid agent subject claim (expected agent:<category>:<name>): {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("aud")
    @classmethod
    def _validate_aud(cls, value: str) -> str:
        if not _AUDIENCE_RE.match(value):
            msg = f"Invalid audience claim (expected 'sentinel.trust' or 'mcp:<server>'): {value!r}"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _enforce_claim_invariants(self) -> AgentIdentityClaims:
        expected_prefix = f"agent:{self.agent_category}:"
        if not self.sub.startswith(expected_prefix):
            msg = (
                f"Subject {self.sub!r} does not match declared agent_category "
                f"{self.agent_category!r}"
            )
            raise ValueError(msg)

        ttl = self.exp - self.iat
        if ttl <= 0:
            msg = "Token exp must be strictly greater than iat"
            raise ValueError(msg)
        if ttl > MAX_TOKEN_TTL_SECONDS:
            msg = f"Token lifetime ({ttl}s) exceeds maximum allowed {MAX_TOKEN_TTL_SECONDS}s"
            raise ValueError(msg)

        if self.act is not None:
            _validate_delegation_narrowing(self.scopes, self.resource_scope, self.act)

        return self


def sign_agent_jwt(
    claims: AgentIdentityClaims,
    private_key: Ed25519PrivateKey,
) -> str:
    """Sign `claims` using hardcoded `EdDSA` (`Ed25519`) exclusively."""
    payload: dict[str, Any] = claims.model_dump(mode="json")
    return jwt.encode(
        payload,
        private_key,
        algorithm="EdDSA",
        headers={"kid": claims.kid, "typ": "JWT"},
    )


def verify_agent_jwt(
    token: str,
    key_manager: Ed25519KeyManager,
    *,
    expected_audience: str,
    expected_issuer: str = DEFAULT_ISSUER,
    expected_investigation_id: UUID | None = None,
    now: datetime | None = None,
) -> AgentIdentityClaims:
    """Verify an Ed25519 agent JWT with strict algorithm, audience, and scope checks.

    Hardcodes `EdDSA` verification to eliminate `alg: none` and algorithm-confusion attacks.
    """
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        msg = f"Malformed JWT header: {exc}"
        raise TokenValidationError(msg) from exc

    # Sharp-edge guard: never accept any algorithm other than hardcoded EdDSA
    if header.get("alg") != "EdDSA":
        msg = f"Unsupported or forbidden JWT algorithm: {header.get('alg')!r} (EdDSA required)"
        raise TokenValidationError(msg)

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        msg = "JWT header missing required 'kid'"
        raise TokenValidationError(msg)

    ts = now or datetime.now(UTC)
    try:
        public_key = key_manager.get_verification_key(kid, now=ts)
    except KeyManagementError as exc:
        raise TokenValidationError(str(exc)) from exc

    try:
        decoded: dict[str, Any] = jwt.decode(
            token,
            public_key,
            algorithms=["EdDSA"],
            audience=expected_audience,
            issuer=expected_issuer,
            options={
                "require": ["iss", "sub", "aud", "exp", "iat", "jti"],
                "verify_exp": False,  # checked deterministically against `ts` below
                "verify_iat": False,
            },
        )
    except jwt.InvalidAudienceError as exc:
        msg = f"Token audience mismatch (expected {expected_audience!r})"
        raise TokenAudienceError(msg) from exc
    except jwt.PyJWTError as exc:
        msg = f"JWT cryptographic or claim verification failed: {exc}"
        raise TokenValidationError(msg) from exc

    if decoded.get("kid") != kid:
        msg = "JWT payload 'kid' does not match signed header 'kid'"
        raise TokenValidationError(msg)

    try:
        claims = AgentIdentityClaims.model_validate(decoded)
    except DelegationViolationError:
        raise
    except ValidationError as exc:
        msg = f"Invalid agent identity claims: {exc}"
        raise TokenValidationError(msg) from exc

    now_epoch = int(ts.timestamp())
    if claims.exp <= now_epoch:
        msg = f"Agent token {claims.jti!r} expired at {claims.exp} (now={now_epoch})"
        raise TokenExpiredError(msg)
    if claims.iat > now_epoch + 5:
        msg = f"Agent token {claims.jti!r} issued in the future (iat={claims.iat})"
        raise TokenValidationError(msg)

    if (
        expected_investigation_id is not None
        and claims.investigation_id != expected_investigation_id
    ):
        msg = (
            f"Cross-investigation token misuse: token bound to {claims.investigation_id}, "
            f"expected {expected_investigation_id}"
        )
        raise TokenValidationError(msg)

    return claims
