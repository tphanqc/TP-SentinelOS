"""Unit and security tests for Ed25519 agent identity, key rotation, and delegation narrowing."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from security.identity import (
    DEFAULT_TRUST_AUDIENCE,
    AgentIdentityService,
    DelegationViolationError,
    Ed25519KeyManager,
    TokenAudienceError,
    TokenExpiredError,
    TokenValidationError,
    sign_agent_jwt,
)


@pytest.mark.unit
def test_issue_and_verify_scoped_ed25519_agent_token() -> None:
    """Verify issued Ed25519 JWT carries all required OAuth 2.1 claims and passes verification."""
    now = datetime(2026, 12, 25, 0, 0, 0, tzinfo=UTC)
    inv_id = uuid4()
    service = AgentIdentityService(Ed25519KeyManager(initial_key_id="kid-v1", now=now))

    token, issued = service.issue_token(
        agent_id="agent:specialist:network_security",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="task-net-101",
        scopes=("network.flow.read", "firewall.rules.read"),
        audience=DEFAULT_TRUST_AUDIENCE,
        resource_scope=("device:fw-lab-01",),
        ttl_seconds=300,
        now=now,
    )

    verified = service.verify_token(
        token,
        expected_audience=DEFAULT_TRUST_AUDIENCE,
        expected_investigation_id=inv_id,
        required_scopes=("network.flow.read",),
        now=now + timedelta(seconds=30),
    )
    assert verified.sub == "agent:specialist:network_security"
    assert verified.investigation_id == inv_id
    assert verified.task_id == "task-net-101"
    assert verified.kid == "kid-v1"
    assert verified.jti == issued.jti

    # Missing required scope fails verification
    with pytest.raises(TokenValidationError, match="missing required scopes"):
        service.verify_token(
            token,
            expected_audience=DEFAULT_TRUST_AUDIENCE,
            required_scopes=("firewall.changes.apply",),
            now=now + timedelta(seconds=30),
        )

    # Individual jti revocation immediately blocks reuse
    service.revoke_token(issued.jti)
    with pytest.raises(TokenValidationError, match="revoked"):
        service.verify_token(token, now=now + timedelta(seconds=31))


@pytest.mark.unit
def test_ed25519_key_rotation_grace_window_revocation_and_public_jwks() -> None:
    """Verify zero-downtime rotation keeps old tokens valid during grace, then expires/revokes."""
    t0 = datetime(2026, 12, 25, 0, 0, 0, tzinfo=UTC)
    km = Ed25519KeyManager(grace_window_seconds=120, initial_key_id="kid-1", now=t0)
    service = AgentIdentityService(km)
    inv_id = uuid4()

    tok_v1, _ = service.issue_token(
        agent_id="agent:control:supervisor",
        agent_category="control",
        investigation_id=inv_id,
        task_id="t-1",
        scopes=("investigation.manage",),
        ttl_seconds=600,
        now=t0,
    )

    # Rotate to kid-2 at t0 + 30s
    t_rot = t0 + timedelta(seconds=30)
    new_kid = km.rotate_key(key_id="kid-2", now=t_rot)
    assert new_kid == "kid-2"

    tok_v2, claims_v2 = service.issue_token(
        agent_id="agent:control:supervisor",
        agent_category="control",
        investigation_id=inv_id,
        task_id="t-2",
        scopes=("investigation.manage",),
        ttl_seconds=600,
        now=t_rot,
    )
    assert claims_v2.kid == "kid-2"

    # Public JWKS exposes both active and grace-window public keys (never private material)
    jwks = km.public_jwks(now=t_rot + timedelta(seconds=10))
    assert {k["kid"] for k in jwks} == {"kid-1", "kid-2"}
    assert all("d" not in k and k["crv"] == "Ed25519" for k in jwks)

    # Old token still verifies inside grace window (t_rot + 60s <= t_rot + 120s)
    service.verify_token(tok_v1, now=t_rot + timedelta(seconds=60))
    service.verify_token(tok_v2, now=t_rot + timedelta(seconds=60))

    # Past grace window (t_rot + 121s), old key is rejected while new key remains valid
    with pytest.raises(TokenValidationError, match="past grace window"):
        service.verify_token(tok_v1, now=t_rot + timedelta(seconds=121))
    service.verify_token(tok_v2, now=t_rot + timedelta(seconds=121))

    # Immediate revocation of kid-2 invalidates tok_v2 instantly
    km.revoke_key("kid-2")
    with pytest.raises(TokenValidationError, match="revoked"):
        service.verify_token(tok_v2, now=t_rot + timedelta(seconds=122))


@pytest.mark.unit
def test_delegation_enforces_monotonic_scope_and_resource_narrowing() -> None:
    """Verify OAuth 2.1 `act` delegation can only narrow scopes, resources, and lifetime."""
    t0 = datetime(2026, 12, 25, 1, 0, 0, tzinfo=UTC)
    inv_id = uuid4()
    service = AgentIdentityService(Ed25519KeyManager(now=t0))

    parent_tok, parent_claims = service.issue_token(
        agent_id="agent:control:supervisor",
        agent_category="control",
        investigation_id=inv_id,
        task_id="task-sup-1",
        scopes=("network.flow.read", "firewall.rules.read", "threat_intel.read"),
        resource_scope=("subnet:10.20.4.0/24", "device:fw-lab-01"),
        ttl_seconds=300,
        now=t0,
    )

    # Valid narrowed delegation to specialist targeting MCP gateway
    t_del = t0 + timedelta(seconds=60)
    child_tok, child_claims = service.delegate_token(
        parent_token=parent_tok,
        child_agent_id="agent:specialist:network_security",
        child_category="specialist",
        child_task_id="task-net-2",
        child_scopes=("network.flow.read",),
        child_audience="mcp:zeek",
        child_resource_scope=("subnet:10.20.4.0/24",),
        ttl_seconds=600,  # requested longer than parent -> MUST be capped to parent.exp
        now=t_del,
    )

    verified_child = service.verify_token(
        child_tok,
        expected_audience="mcp:zeek",
        expected_investigation_id=inv_id,
        required_scopes=("network.flow.read",),
        now=t_del + timedelta(seconds=10),
    )
    assert verified_child.exp == parent_claims.exp
    assert verified_child.act is not None
    assert verified_child.act.sub == "agent:control:supervisor"
    assert verified_child.investigation_id == inv_id
    assert child_claims.resource_scope == ("subnet:10.20.4.0/24",)

    # Forbidden: scope widening
    with pytest.raises(DelegationViolationError, match="not held by parent"):
        service.delegate_token(
            parent_token=parent_tok,
            child_agent_id="agent:specialist:network_security",
            child_category="specialist",
            child_task_id="task-escalate",
            child_scopes=("network.flow.read", "firewall.changes.apply"),
            now=t_del,
        )

    # Forbidden: resource_scope widening
    with pytest.raises(DelegationViolationError, match="resource_scope widening"):
        service.delegate_token(
            parent_token=parent_tok,
            child_agent_id="agent:specialist:network_security",
            child_category="specialist",
            child_task_id="task-wide-res",
            child_scopes=("network.flow.read",),
            child_resource_scope=("device:fw-prod-99",),
            now=t_del,
        )


@pytest.mark.unit
def test_rejects_expired_wrong_audience_forged_alg_none_and_cross_investigation_tokens() -> None:
    """Verify all critical JWT attack classes fail deterministically."""
    t0 = datetime(2026, 12, 25, 2, 0, 0, tzinfo=UTC)
    inv_a = uuid4()
    inv_b = uuid4()
    service = AgentIdentityService(Ed25519KeyManager(initial_key_id="kid-sec", now=t0))

    token, claims = service.issue_token(
        agent_id="agent:specialist:threat_intel",
        agent_category="specialist",
        investigation_id=inv_a,
        task_id="task-ti-1",
        scopes=("threat_intel.read",),
        audience="mcp:opencti",
        ttl_seconds=120,
        now=t0,
    )

    # 1. Expired token rejected
    with pytest.raises(TokenExpiredError, match="expired"):
        service.verify_token(
            token,
            expected_audience="mcp:opencti",
            now=t0 + timedelta(seconds=121),
        )

    # 2. Wrong audience rejected (token for mcp:opencti cannot be used on sentinel.trust)
    with pytest.raises(TokenAudienceError, match="audience mismatch"):
        service.verify_token(
            token,
            expected_audience=DEFAULT_TRUST_AUDIENCE,
            now=t0 + timedelta(seconds=10),
        )

    # 3. Cross-investigation token misuse rejected
    with pytest.raises(TokenValidationError, match="Cross-investigation"):
        service.verify_token(
            token,
            expected_audience="mcp:opencti",
            expected_investigation_id=inv_b,
            now=t0 + timedelta(seconds=10),
        )

    # 4. Forged signature (signed with attacker's Ed25519 keypair using legitimate kid)
    attacker_priv = Ed25519PrivateKey.generate()
    forged_token = sign_agent_jwt(claims, attacker_priv)
    with pytest.raises(TokenValidationError, match="verification failed"):
        service.verify_token(
            forged_token,
            expected_audience="mcp:opencti",
            now=t0 + timedelta(seconds=10),
        )

    # 5. Unsigned alg="none" attack hard-rejected
    none_header_bytes = json.dumps(
        {"alg": "none", "typ": "JWT", "kid": "kid-sec"}
    ).encode()
    none_header = (
        base64.urlsafe_b64encode(none_header_bytes)
        .rstrip(b"=")
        .decode("ascii")
    )
    payload_b64 = token.split(".")[1]
    alg_none_token = f"{none_header}.{payload_b64}."
    with pytest.raises(TokenValidationError, match="EdDSA required"):
        service.verify_token(
            alg_none_token,
            expected_audience="mcp:opencti",
            now=t0 + timedelta(seconds=10),
        )

    # 6. HS256 algorithm-confusion attack hard-rejected
    hs256_token = jwt.encode(
        claims.model_dump(mode="json"),
        "attacker-hmac-secret-at-least-32-bytes",
        algorithm="HS256",
        headers={"kid": "kid-sec"},
    )
    with pytest.raises(TokenValidationError, match="EdDSA required"):
        service.verify_token(
            hs256_token,
            expected_audience="mcp:opencti",
            now=t0 + timedelta(seconds=10),
        )
