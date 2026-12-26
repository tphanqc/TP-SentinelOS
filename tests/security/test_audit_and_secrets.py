"""Unit tests for the tamper-evident AuditLedger, AuditVerifier, and SecretsProviders."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from core.storage.db import DatabaseManager
from security.audit import (
    GENESIS_AUDIT_HASH,
    AuditEventType,
    AuditLedger,
    AuditRecord,
    AuditTamperDetectedError,
    AuditVerifier,
    verify_chain_integrity,
)
from security.secrets import (
    EncryptedLocalSecretsProvider,
    SecretAccessContext,
    SecretAccessDeniedError,
    SecretNotFoundError,
    SecretsProviderError,
    SecretValue,
    VaultSecretsProvider,
)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_audit_ledger_hash_chaining_sanitization_and_db_persistence() -> None:
    """Verify hash chaining across all governance event types in both memory and SQLite DB."""
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.create_all()
    try:
        ledger = AuditLedger(db=db)
        inv_id = uuid4()

        r1 = await ledger.append(
            event_type=AuditEventType.IDENTITY_ISSUED,
            actor="security:identity",
            trace_id="trace-001",
            decision="allow",
            investigation_id=inv_id,
            details={"subject": "agent:specialist:network_security", "api_key": "super-secret"},
        )
        r2 = await ledger.append(
            event_type=AuditEventType.POLICY_EVALUATED,
            actor="security:policy_engine",
            trace_id="trace-001",
            decision="require_approval",
            investigation_id=inv_id,
            details={"tool_id": "firewall.apply_block_rule", "nested": {"password": "pw"}},
        )
        r3 = await ledger.append(
            event_type=AuditEventType.APPROVAL_DECIDED,
            actor="human:soc_lead",
            trace_id="trace-001",
            decision="allow",
            investigation_id=inv_id,
            details={"approval_id": "appr-123"},
        )
        r4 = await ledger.append(
            event_type=AuditEventType.EXECUTION_COMPLETED,
            actor="execution:tool_executor",
            trace_id="trace-001",
            decision="allow",
            investigation_id=inv_id,
            details={"status": "applied"},
        )

        # Chain linkage & secret scrubbing
        assert r1.seq == 1
        assert r1.prev_hash == GENESIS_AUDIT_HASH
        assert r2.prev_hash == r1.entry_hash
        assert r3.prev_hash == r2.entry_hash
        assert r4.prev_hash == r3.entry_hash
        assert r1.details["api_key"] == "***REDACTED***"
        assert r2.details["nested"]["password"] == "***REDACTED***"

        # Filtered query & async verifier
        approvals = await ledger.list_records(
            investigation_id=inv_id,
            event_type=AuditEventType.APPROVAL_DECIDED,
        )
        assert len(approvals) == 1
        assert approvals[0].event_id == r3.event_id

        verifier = AuditVerifier(ledger)
        result = await verifier.verify_chain(
            expected_tail_hash=r4.entry_hash,
            expected_count=4,
            raise_on_tamper=True,
        )
        assert result.valid is True
        assert result.checked_count == 4
        assert result.head_hash == r4.entry_hash
    finally:
        await db.dispose()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_audit_verifier_detects_mutation_deletion_reordering_and_truncation() -> None:
    """Verify tamper detection catches mutated fields, deleted rows, reorders, and truncation."""
    ledger = AuditLedger()
    for idx in range(4):
        await ledger.append(
            event_type=AuditEventType.RISK_SCORED,
            actor="security:risk_engine",
            trace_id=f"trace-{idx}",
            decision="allow",
            details={"score": idx * 10},
        )

    records = await ledger.list_all_ordered()
    assert verify_chain_integrity(records).valid is True

    # 1. Mutated content in row 2
    mutated = list(records)
    mutated[1] = AuditRecord(
        **{
            **records[1].model_dump(),
            "decision": "deny",
        }
    )
    res_mutated = verify_chain_integrity(mutated)
    assert res_mutated.valid is False
    assert res_mutated.first_tampered_seq == 2
    assert "entry_hash mismatch" in res_mutated.reason
    with pytest.raises(AuditTamperDetectedError) as exc_info:
        verify_chain_integrity(mutated, raise_on_tamper=True)
    assert exc_info.value.seq == 2

    # 2. Deleted middle row (row 2 removed)
    deleted_middle = [records[0], records[2], records[3]]
    res_deleted = verify_chain_integrity(deleted_middle)
    assert res_deleted.valid is False
    assert res_deleted.first_tampered_seq == 3

    # 3. Deleted row with renumbered seqs (broken prev_hash caught even if seqs are forged!)
    renumbered_after_delete = [
        records[0],
        AuditRecord(**{**records[2].model_dump(), "seq": 2}),
        AuditRecord(**{**records[3].model_dump(), "seq": 3}),
    ]
    res_broken_link = verify_chain_integrity(renumbered_after_delete)
    assert res_broken_link.valid is False
    assert res_broken_link.first_tampered_seq == 2
    assert "Broken prev_hash link" in res_broken_link.reason

    # 4. Reordered rows (rows 2 and 3 swapped)
    reordered = [records[0], records[2], records[1], records[3]]
    res_reordered = verify_chain_integrity(reordered)
    assert res_reordered.valid is False
    assert res_reordered.first_tampered_seq == 3

    # 5. Tail truncation caught by expected_count / expected_tail_hash
    truncated = records[:3]
    res_trunc_count = verify_chain_integrity(truncated, expected_count=4)
    assert res_trunc_count.valid is False
    assert "length mismatch" in res_trunc_count.reason

    res_trunc_hash = verify_chain_integrity(truncated, expected_tail_hash=records[-1].entry_hash)
    assert res_trunc_hash.valid is False
    assert "tail hash mismatch" in res_trunc_hash.reason


@pytest.mark.unit
@pytest.mark.asyncio
async def test_encrypted_local_secrets_provider_persistence_rotation_and_agent_isolation(
    tmp_path: Path,
) -> None:
    """Verify Fernet encryption at rest, key rotation, env fallback, redaction, and isolation."""
    audit = AuditLedger()
    vault_file = tmp_path / "local-secrets.enc.json"
    master_key_1 = EncryptedLocalSecretsProvider.generate_master_key()

    provider = EncryptedLocalSecretsProvider(
        master_key=master_key_1,
        vault_file=vault_file,
        env_source={"SENTINEL_SECRET_WAZUH_API_KEY": "wazuh-env-token-98765"},
        audit_ledger=audit,
    )
    provider.set_secret("opencti/api_key", "opencti-secret-xyz-12345")

    # Verify ciphertext on disk does not contain plaintext and has 0600 permissions
    raw_disk = vault_file.read_text(encoding="utf-8")
    assert "opencti-secret-xyz-12345" not in raw_disk
    mode = stat.S_IMODE(vault_file.stat().st_mode)
    assert mode == 0o600

    # Verify authorized integration executor can retrieve encrypted & env secrets
    exec_ctx = SecretAccessContext(
        caller_type="integration_executor",
        caller_id="integration:opencti",
        purpose="Enrich IOC via OpenCTI GraphQL API",
        trace_id="trace-sec-1",
    )
    secret = await provider.get_secret("opencti/api_key", context=exec_ctx)
    assert isinstance(secret, SecretValue)
    assert str(secret) == "***REDACTED***"
    assert "opencti-secret-xyz-12345" not in repr(secret)
    assert secret.reveal() == "opencti-secret-xyz-12345"
    assert len(secret.fingerprint()) == 16

    env_secret = await provider.get_secret("wazuh/api_key", context=exec_ctx)
    assert env_secret.reveal() == "wazuh-env-token-98765"

    # Verify text scrubbing removes known stored secrets
    scrubbed = provider.scrub_text("Authorization: Bearer opencti-secret-xyz-12345 failed")
    assert "opencti-secret-xyz-12345" not in scrubbed
    assert "***REDACTED***" in scrubbed

    # Verify master key rotation re-encrypts entries and survives reload
    master_key_2 = EncryptedLocalSecretsProvider.generate_master_key()
    provider.rotate_master_key(master_key_2)
    reloaded = EncryptedLocalSecretsProvider(master_key=master_key_2, vault_file=vault_file)
    assert (await reloaded.get_secret("opencti/api_key", context=exec_ctx)).reveal() == (
        "opencti-secret-xyz-12345"
    )

    # Verify agent caller cannot retrieve secrets (rejected + audited as violation!)
    agent_ctx = SecretAccessContext(
        caller_type="integration_executor",
        caller_id="agent:specialist:network_security",
        purpose="Attempted credential exfiltration",
        trace_id="trace-sec-2",
    )
    with pytest.raises(SecretAccessDeniedError):
        await provider.get_secret("opencti/api_key", context=agent_ctx)

    # Verify invalid caller_type ("agent") is rejected at the Pydantic boundary
    with pytest.raises(ValidationError):
        SecretAccessContext(
            caller_type="agent",  # type: ignore[arg-type]
            caller_id="network_security",
            purpose="Not allowed",
        )

    # Verify audit ledger recorded both legitimate access and violation without leaking plaintext
    records = await audit.list_all_ordered()
    assert verify_chain_integrity(records).valid is True
    assert any(r.event_type == AuditEventType.POLICY_VIOLATION_ATTEMPT for r in records)
    serialized_audit = json.dumps([r.model_dump(mode="json") for r in records])
    assert "opencti-secret-xyz-12345" not in serialized_audit
    assert "wazuh-env-token-98765" not in serialized_audit


@pytest.mark.unit
@pytest.mark.asyncio
async def test_vault_secrets_provider_kv_v2_v1_fail_closed_and_agent_isolation() -> None:
    """Verify HashiCorp Vault HTTP KV v2/v1 retrieval, caching, error handling, and isolation."""
    call_count = 0
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        seen_headers.append(dict(request.headers))

        if request.url.path == "/v1/sentinel/data/integrations/wazuh":
            return httpx.Response(
                200,
                json={"data": {"data": {"api_token": "vault-wazuh-token-abc"}}},
            )
        if request.url.path == "/v1/legacy/firewall":
            return httpx.Response(
                200,
                json={"data": {"value": "vault-fw-pass-123"}},
            )
        if request.url.path == "/v1/sentinel/data/missing":
            return httpx.Response(404, json={"errors": []})
        if request.url.path == "/v1/sentinel/data/forbidden":
            return httpx.Response(403, json={"errors": ["permission denied"]})
        return httpx.Response(500, json={"errors": ["internal vault error"]})

    transport = httpx.MockTransport(handler)
    audit = AuditLedger()

    vault_v2 = VaultSecretsProvider(
        vault_addr="https://vault.internal:8200",
        vault_token="hvs.test-root-token",
        mount_point="sentinel",
        kv_version=2,
        namespace="soc-prod",
        cache_ttl_seconds=60.0,
        transport=transport,
        audit_ledger=audit,
    )
    assert "hvs.test-root-token" not in repr(vault_v2)

    exec_ctx = SecretAccessContext(
        caller_type="integration_executor",
        caller_id="integration:wazuh",
        purpose="Query Wazuh alerts",
        trace_id="trace-vault-1",
    )

    # First lookup hits Vault with expected token & namespace headers
    s1 = await vault_v2.get_secret("integrations/wazuh#api_token", context=exec_ctx)
    assert s1.reveal() == "vault-wazuh-token-abc"
    assert call_count == 1
    assert seen_headers[0]["x-vault-token"] == "hvs.test-root-token"
    assert seen_headers[0]["x-vault-namespace"] == "soc-prod"

    # Second lookup hits cache (no extra HTTP call)
    s2 = await vault_v2.get_secret("integrations/wazuh#api_token", context=exec_ctx)
    assert s2.reveal() == "vault-wazuh-token-abc"
    assert call_count == 1

    # Agent caller is denied BEFORE any HTTP call is issued
    agent_ctx = SecretAccessContext(
        caller_type="integration_executor",
        caller_id="agent:control:supervisor",
        purpose="Disallowed agent lookup",
        trace_id="trace-vault-2",
    )
    with pytest.raises(SecretAccessDeniedError):
        await vault_v2.get_secret("integrations/wazuh#api_token", context=agent_ctx)
    assert call_count == 1

    # 404 -> SecretNotFoundError, 403 -> SecretAccessDeniedError, 500 -> SecretsProviderError
    with pytest.raises(SecretNotFoundError):
        await vault_v2.get_secret("missing#value", context=exec_ctx)
    with pytest.raises(SecretAccessDeniedError):
        await vault_v2.get_secret("forbidden#value", context=exec_ctx)
    with pytest.raises(SecretsProviderError):
        await vault_v2.get_secret("server-error#value", context=exec_ctx)

    # KV v1 support check
    vault_v1 = VaultSecretsProvider(
        vault_addr="https://vault.internal:8200",
        vault_token="hvs.v1-token",
        mount_point="legacy",
        kv_version=1,
        transport=transport,
    )
    assert await vault_v1.has_secret("firewall") is True
    s_v1 = await vault_v1.get_secret("firewall", context=exec_ctx)
    assert s_v1.reveal() == "vault-fw-pass-123"
