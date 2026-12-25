"""Cryptographic Ed25519 agent identity, key rotation, and scoped delegation tokens."""

from security.identity.keys import Ed25519KeyManager, Ed25519KeyRecord, KeyManagementError
from security.identity.service import AgentIdentityService
from security.identity.tokens import (
    DEFAULT_ISSUER,
    DEFAULT_TRUST_AUDIENCE,
    MAX_TOKEN_TTL_SECONDS,
    ActorClaim,
    AgentIdentityCategory,
    AgentIdentityClaims,
    DelegationViolationError,
    TokenAudienceError,
    TokenExpiredError,
    TokenValidationError,
    sign_agent_jwt,
    verify_agent_jwt,
)

__all__ = [
    "DEFAULT_ISSUER",
    "DEFAULT_TRUST_AUDIENCE",
    "MAX_TOKEN_TTL_SECONDS",
    "ActorClaim",
    "AgentIdentityCategory",
    "AgentIdentityClaims",
    "AgentIdentityService",
    "DelegationViolationError",
    "Ed25519KeyManager",
    "Ed25519KeyRecord",
    "KeyManagementError",
    "TokenAudienceError",
    "TokenExpiredError",
    "TokenValidationError",
    "sign_agent_jwt",
    "verify_agent_jwt",
]
