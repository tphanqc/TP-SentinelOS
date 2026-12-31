"""Unit tests for BaseIntegrationConnector and Wazuh SIEM/EDR Connector."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import pytest

from core.configuration.settings import SentinelSettings
from core.configuration.telemetry import configure_telemetry
from core.event_bus.memory_bus import InMemoryEventBus
from core.event_bus.subjects import Subjects
from core.schemas.actions import ExecutionGrant
from core.storage.evidence_store import EvidenceStore
from integrations.base import (
    BaseIntegrationConnector,
    CircuitBreakerState,
    ConnectorCapabilities,
    ConnectorCapabilityError,
    ConnectorCircuitOpenError,
    ConnectorConfig,
    ConnectorError,
    ConnectorRateLimitError,
    ConnectorRequestError,
)
from integrations.wazuh import WazuhConnector, normalize_wazuh_alert
from intelligence.knowledge_graph import KnowledgeGraphService
from intelligence.knowledge_graph.ontology import EdgeType, NodeLabel
from security.secrets.vault_adapter import EncryptedLocalSecretsProvider

# ---------------------------------------------------------------------------
# Realistic Wazuh Alert Fixtures
# ---------------------------------------------------------------------------

OUTBOUND_BINARY_SHA256 = "a" * 64

WAZUH_ALERT_OUTBOUND_BINARY: dict[str, Any] = {
    "id": "1735603200.10001",
    "timestamp": "2026-12-31T08:00:05.000+0000",
    "rule": {
        "id": "100210",
        "level": 13,
        "description": "Suspicious unsigned outbound binary execution from staging path",
        "groups": ["audit", "sysmon", "attack"],
        "mitre": {
            "id": ["T1059.004", "T1071.001"],
            "tactic": ["Execution", "Command and Control"],
        },
    },
    "agent": {
        "id": "001",
        "name": "prod-web-01",
        "ip": "10.10.20.15",
    },
    "data": {
        "dstip": "198.51.100.77",
        "domain": "c2.evil.example",
        "srcuser": "svc_backup",
        "process": {
            "pid": 4192,
            "ppid": 1102,
            "name": "/opt/staging/payload_runner",
            "cmdline": "/opt/staging/payload_runner --connect 198.51.100.77:443",
            "sha256": OUTBOUND_BINARY_SHA256,
            "user": "svc_backup",
        },
    },
    "full_log": (
        "auditd: pid=4192 exe=/opt/staging/payload_runner user=svc_backup "
        "dst=198.51.100.77 domain=c2.evil.example"
    ),
}

WAZUH_ALERT_PRIVESC: dict[str, Any] = {
    "id": "1735603260.10002",
    "timestamp": "2026-12-31T08:01:00.000+0000",
    "rule": {
        "id": "5402",
        "level": 12,
        "description": "Successful sudo to ROOT executed (privilege escalation)",
        "groups": ["syslog", "sudo", "privilege_escalation"],
        "mitre": {"id": ["T1548.003"], "tactic": ["Privilege Escalation"]},
    },
    "agent": {
        "id": "002",
        "name": "prod-app-02",
        "ip": "10.10.20.22",
    },
    "data": {
        "srcuser": "svc_backup",
        "dstuser": "root",
    },
    "full_log": "sudo: svc_backup : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh",
}

WAZUH_ALERT_BRUTE_FORCE: dict[str, Any] = {
    "id": "1735603320.10003",
    "timestamp": "2026-12-31T08:02:00.000+0000",
    "rule": {
        "id": "5763",
        "level": 10,
        "description": "sshd: brute force trying to get access to the system",
        "groups": ["syslog", "sshd", "authentication_failures"],
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
    },
    "agent": {
        "id": "003",
        "name": "prod-bastion-01",
        "ip": "10.10.1.5",
    },
    "data": {
        "srcip": "203.0.113.44",
        "dstuser": "admin",
    },
    "full_log": "sshd[9021]: Failed password for admin from 203.0.113.44 port 55210 ssh2",
}


class FakeClock:
    """Deterministic monotonic clock for rate-limiter and circuit-breaker tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def _noop_sleep(_delay: float) -> None:
    return None


def _make_grant(*, expired: bool = False) -> ExecutionGrant:
    now = datetime.now(UTC)
    issued = now - timedelta(minutes=4) if expired else now
    expires = now - timedelta(minutes=1) if expired else now + timedelta(minutes=4)
    return ExecutionGrant(
        nonce=uuid4().hex,
        action_digest="sha256:" + "b" * 64,
        investigation_id=uuid4(),
        agent_id="agent:execution:remediation",
        tool_id="firewall.apply_block_rule",
        target_resource="device:fw-lab-01",
        decision="allow",
        approved_by="human:soc-lead",
        issued_at=issued,
        expires_at=expires,
        signature="ed25519:test-grant-signature-value",
        key_id="trust-key-v1",
    )


# ---------------------------------------------------------------------------
# BaseIntegrationConnector Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_base_connector_capabilities_secrets_and_evidence_archival() -> None:
    """Verify read-only defaults, ExecutionGrant write gate, SecretsProvider, and EvidenceStore."""
    secrets = EncryptedLocalSecretsProvider()
    secrets.set_secret("wazuh/api_key", "super-secret-token-value")
    evidence = EvidenceStore()
    inv_id = uuid4()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "path": request.url.path})

    ro_config = ConnectorConfig(
        connector_id="ro-sensor",
        integration_type="generic",
        base_url="https://sensor.internal",
        secret_refs={"api_key": "wazuh/api_key"},
    )
    async with BaseIntegrationConnector(
        ro_config,
        secrets_provider=secrets,
        evidence_store=evidence,
        transport=httpx.MockTransport(handler),
    ) as ro_conn:
        # Read-only connector blocks write operations
        with pytest.raises(ConnectorCapabilityError, match="read-only"):
            await ro_conn.request("POST", "/rules", operation="add_rule", mode="write")

        # Secrets resolved strictly via integration_executor context and redacted on repr/str
        secret = await ro_conn.resolve_secret("api_key", purpose="test_auth")
        assert str(secret) == "***REDACTED***"
        assert "super-secret-token-value" not in repr(secret)
        assert secret.reveal() == "super-secret-token-value"

        # Read request archives raw response in EvidenceStore and redacts sensitive metadata keys
        resp, digest, rec = await ro_conn.request(
            "GET",
            "/status",
            operation="get_status",
            investigation_id=inv_id,
        )
        assert resp.status_code == 200
        assert rec is not None
        assert rec.digest == digest
        artifact = evidence.get(digest)
        assert json.loads(artifact.content.decode("utf-8"))["ok"] is True

        # Archival redacts any accidental secret-named metadata keys
        _, safe_rec = ro_conn.archive_evidence(
            {"event": "ok"},
            operation="meta_test",
            investigation_id=inv_id,
            metadata={"api_key": "LEAK", "safe": "visible"},
        )
        assert safe_rec is not None
        assert safe_rec.metadata["api_key"] == "***REDACTED***"
        assert safe_rec.metadata["safe"] == "visible"

    # Write-enabled connector STILL enforces AgentTrust ExecutionGrant
    rw_config = ConnectorConfig(
        connector_id="rw-fw",
        integration_type="firewall",
        base_url="https://fw.internal",
        capabilities=ConnectorCapabilities(can_read=True, can_write=True),
    )
    async with BaseIntegrationConnector(
        rw_config,
        transport=httpx.MockTransport(handler),
    ) as rw_conn:
        with pytest.raises(ConnectorCapabilityError, match="ExecutionGrant"):
            await rw_conn.request("POST", "/block", operation="block_ip", mode="write")

        with pytest.raises(ConnectorCapabilityError, match="expired"):
            await rw_conn.request(
                "POST",
                "/block",
                operation="block_ip",
                mode="write",
                grant=_make_grant(expired=True),
            )

        resp, _digest, _rec = await rw_conn.request(
            "POST",
            "/block",
            operation="block_ip",
            mode="write",
            grant=_make_grant(expired=False),
        )
        assert resp.status_code == 200


@pytest.mark.unit
@pytest.mark.asyncio
async def test_base_connector_rate_limit_retries_and_circuit_breaker() -> None:
    """Verify token-bucket rate limiter, exponential retries, and circuit breaker recovery."""
    clock = FakeClock()
    attempts = 0
    mode_state = {"behavior": "flaky"}

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if mode_state["behavior"] == "flaky":
            # Fail twice with 503, then succeed on attempt 3
            if attempts < 3:
                return httpx.Response(503, json={"error": "temporarily unavailable"})
            return httpx.Response(200, json={"recovered": True})
        if mode_state["behavior"] == "down":
            return httpx.Response(502, json={"error": "bad gateway"})
        return httpx.Response(200, json={"ok": True})

    config = ConnectorConfig(
        connector_id="resilient-siem",
        integration_type="siem",
        base_url="https://siem.internal",
        max_retries=2,
        backoff_base_seconds=0.01,
        circuit_breaker_threshold=2,
        circuit_breaker_cooldown_seconds=30.0,
        rate_limit_rps=1.0,
        rate_limit_burst=2,
        rate_limit_wait=False,
    )

    async with BaseIntegrationConnector(
        config,
        transport=httpx.MockTransport(handler),
        clock=clock,
        sleep_fn=_noop_sleep,
    ) as conn:
        # 1. Transient 503s retried and succeed on 3rd attempt
        resp, _digest, _rec = await conn.request("GET", "/ping", operation="ping")
        assert resp.status_code == 200
        assert attempts == 3
        assert conn.metrics().retries_performed == 2
        assert conn.circuit_state == CircuitBreakerState.CLOSED

        # 2. Consume remaining burst token, then next immediate call is rate-limited
        mode_state["behavior"] = "ok"
        await conn.request("GET", "/ping", operation="ping")
        with pytest.raises(ConnectorRateLimitError):
            await conn.request("GET", "/ping", operation="ping")
        assert conn.metrics().rate_limited_count == 1

        # Advance clock to refill tokens
        clock.advance(5.0)

        # 3. Persistent 502s exhaust retries twice and trip circuit breaker to OPEN
        mode_state["behavior"] = "down"
        with pytest.raises(ConnectorRequestError):
            await conn.request("GET", "/ping", operation="ping")
        with pytest.raises(ConnectorRequestError):
            await conn.request("GET", "/ping", operation="ping")

        assert (await conn.health_check()).circuit_state == CircuitBreakerState.OPEN
        with pytest.raises(ConnectorCircuitOpenError):
            await conn.request("GET", "/ping", operation="ping")
        assert conn.metrics().circuit_open_rejections == 1

        # 4. After cooldown, circuit transitions to HALF_OPEN and recovers to CLOSED on success
        clock.advance(31.0)
        assert (await conn.health_check()).circuit_state == CircuitBreakerState.HALF_OPEN
        mode_state["behavior"] = "ok"
        resp2, _d2, _r2 = await conn.request("GET", "/ping", operation="ping")
        assert resp2.status_code == 200
        assert (await conn.health_check()).circuit_state == CircuitBreakerState.CLOSED


# ---------------------------------------------------------------------------
# Wazuh Normalizer & Fixture Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_wazuh_normalizer_realistic_alert_fixtures() -> None:
    """Verify realistic Wazuh alerts map accurately to SecurityEvent + Knowledge Graph entities."""
    inv_id = uuid4()

    # 1. Suspicious outbound binary execution
    b_exec = normalize_wazuh_alert(
        WAZUH_ALERT_OUTBOUND_BINARY,
        environment="prod",
        investigation_id=inv_id,
    )
    ev_exec = b_exec.event
    assert ev_exec.source_integration == "wazuh"
    assert ev_exec.event_type == "endpoint.process_execution"
    assert ev_exec.severity == "high"
    assert set(ev_exec.mitre_techniques) == {"T1059.004", "T1071.001"}
    ioc_pairs = {(i.ioc_type, i.value) for i in ev_exec.indicators}
    assert ("ip", "198.51.100.77") in ioc_pairs
    assert ("domain", "c2.evil.example") in ioc_pairs
    assert ("process", "/opt/staging/payload_runner") in ioc_pairs
    assert ("user", "svc_backup") in ioc_pairs
    assert ("file_hash", f"sha256:{OUTBOUND_BINARY_SHA256}") in ioc_pairs

    labels = {n.label for n in b_exec.nodes}
    assert {
        NodeLabel.DEVICE,
        NodeLabel.PROCESS,
        NodeLabel.USER,
        NodeLabel.IP_ADDRESS,
        NodeLabel.DOMAIN,
    }.issubset(labels)
    edge_types = {e.edge_type for e in b_exec.edges}
    assert {
        EdgeType.RUNS,
        EdgeType.EXECUTED_BY,
        EdgeType.COMMUNICATES_WITH,
    }.issubset(edge_types)

    # 2. Privilege escalation
    b_priv = normalize_wazuh_alert(
        WAZUH_ALERT_PRIVESC,
        environment="prod",
        investigation_id=inv_id,
    )
    assert b_priv.event.event_type == "identity.privilege_escalation"
    assert b_priv.event.severity == "high"
    assert "T1548.003" in b_priv.event.mitre_techniques
    svc_user = next(
        n for n in b_priv.nodes if n.label == NodeLabel.USER and n.natural_key == "svc_backup"
    )
    assert svc_user.properties["privilege_tier"] == "elevated"

    # 3. Brute-force SSH login
    b_brute = normalize_wazuh_alert(
        WAZUH_ALERT_BRUTE_FORCE,
        environment="prod",
        investigation_id=inv_id,
    )
    assert b_brute.event.event_type == "identity.brute_force"
    assert b_brute.event.severity == "medium"
    assert "T1110" in b_brute.event.mitre_techniques
    attacker_ip = next(n for n in b_brute.nodes if n.label == NodeLabel.IP_ADDRESS)
    assert attacker_ip.natural_key == "203.0.113.44"
    assert attacker_ip.properties["is_internal"] is False
    assert any(
        e.edge_type == EdgeType.COMMUNICATES_WITH
        and e.source_id == "IPAddress:203.0.113.44"
        and e.target_id == "Device:prod-bastion-01"
        for e in b_brute.edges
    )


# ---------------------------------------------------------------------------
# WazuhConnector Full API, JWT Refresh, EvidenceStore, EventBus & KG Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.asyncio
async def test_wazuh_connector_end_to_end_api_evidence_kg_and_jwt_refresh() -> None:
    """Exercise WazuhConnector JWT auth, refresh on 401, alerts, vulns, pkgs, processes & FIM."""
    secrets = EncryptedLocalSecretsProvider()
    secrets.set_secret("wazuh/user", "sentinel-siem-reader")
    secrets.set_secret("wazuh/pass", "very-strong-wazuh-pass")

    evidence = EvidenceStore()
    kg = KnowledgeGraphService()
    bus = InMemoryEventBus()
    telemetry = configure_telemetry(SentinelSettings(env="test"), in_memory=True)
    inv_id = uuid4()

    published_events: list[dict[str, Any]] = []

    async def _on_alert(ctx: Any) -> None:
        published_events.append(ctx.message.payload)
        await ctx.ack()

    await bus.subscribe(Subjects.ALERTS_INGESTED, _on_alert)

    auth_calls = 0
    process_calls = 0

    def mock_wazuh(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls, process_calls
        path = request.url.path

        if path == "/security/user/authenticate":
            auth_calls += 1
            auth_header = request.headers.get("authorization", "")
            assert auth_header.startswith("Basic ")
            decoded = base64.b64decode(auth_header.split(" ", 1)[1]).decode("utf-8")
            assert decoded == "sentinel-siem-reader:very-strong-wazuh-pass"
            return httpx.Response(200, json={"data": {"token": f"jwt-token-v{auth_calls}"}})

        # Require Bearer JWT on all non-auth routes
        bearer = request.headers.get("authorization", "")
        assert bearer.startswith("Bearer jwt-token-v")

        if path == "/manager/info":
            return httpx.Response(
                200,
                json={"data": {"affected_items": [{"version": "v4.9.2"}]}},
            )

        if path == "/agents":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "id": "001",
                                "name": "prod-web-01",
                                "ip": "10.10.20.15",
                                "status": "active",
                                "os": {"name": "Ubuntu", "version": "24.04"},
                                "version": "Wazuh v4.9.2",
                                "lastKeepAlive": "2026-12-31T08:00:00Z",
                                "group": ["prod-web"],
                            }
                        ]
                    }
                },
            )

        if path == "/alerts":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            WAZUH_ALERT_OUTBOUND_BINARY,
                            WAZUH_ALERT_PRIVESC,
                            WAZUH_ALERT_BRUTE_FORCE,
                        ]
                    }
                },
            )

        if path == "/vulnerability/001":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "cve": "CVE-2025-4321",
                                "severity": "Critical",
                                "cvss3_score": 9.8,
                                "name": "openssl",
                                "version": "3.0.2",
                                "title": "Remote code execution in OpenSSL",
                                "status": "VALID",
                            }
                        ]
                    }
                },
            )

        if path == "/syscollector/001/packages":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "name": "openssl",
                                "version": "3.0.2",
                                "architecture": "amd64",
                                "vendor": "Ubuntu",
                                "format": "deb",
                            }
                        ]
                    }
                },
            )

        if path == "/syscollector/001/processes":
            process_calls += 1
            # Simulate expired JWT on first call -> connector must auto-refresh and retry
            if process_calls == 1:
                return httpx.Response(401, json={"title": "Unauthorized"})
            assert bearer == "Bearer jwt-token-v2"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "pid": 4192,
                                "ppid": 1102,
                                "name": "payload_runner",
                                "cmd": "/opt/staging/payload_runner --connect 198.51.100.77:443",
                                "euser": "svc_backup",
                                "state": "S",
                                "start_time": 1735603200,
                            }
                        ]
                    }
                },
            )

        if path == "/syscheck/001":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "file": "/etc/cron.d/persist",
                                "event": "added",
                                "sha256": "c" * 64,
                                "size": 128,
                                "uname": "root",
                                "perm": "rw-r--r--",
                                "mtime": "2026-12-31T08:01:30Z",
                            }
                        ]
                    }
                },
            )

        return httpx.Response(404, json={"detail": "not found"})

    config = ConnectorConfig(
        connector_id="wazuh-prod",
        integration_type="wazuh",
        base_url="https://wazuh.internal:55000",
        secret_refs={"username": "wazuh/user", "password": "wazuh/pass"},
        rate_limit_rps=100.0,
        rate_limit_burst=100,
    )

    async with WazuhConnector(
        config,
        secrets_provider=secrets,
        evidence_store=evidence,
        knowledge_graph=kg,
        event_bus=bus,
        telemetry=telemetry,
        transport=httpx.MockTransport(mock_wazuh),
        environment="prod",
    ) as wazuh:
        health = await wazuh.health_check()
        assert health.status == "healthy"
        assert "v4.9.2" in health.detail

        # Agent status lookup
        agent = await wazuh.get_agent_status("001", investigation_id=inv_id)
        assert agent is not None
        assert agent.name == "prod-web-01"
        assert agent.status == "active"

        # Poll alerts: filter min_level=10 -> gets all 3 realistic alerts, syncs KG & EventBus
        bundles = await wazuh.poll_alerts(
            min_level=10,
            investigation_id=inv_id,
            sync_graph=True,
            publish_events=True,
        )
        assert len(bundles) == 3
        assert len(published_events) == 3

        # Verify raw payloads are archived and tamper-verified in EvidenceStore
        for bundle in bundles:
            artifact = evidence.get(bundle.event.raw_payload_hash)
            assert artifact.record.investigation_id == inv_id

        # Host vulnerabilities synced to Knowledge Graph
        vulns = await wazuh.get_host_vulnerabilities(
            "001",
            device_asset_id="prod-web-01",
            investigation_id=inv_id,
            sync_graph=True,
        )
        assert len(vulns) == 1
        assert vulns[0].cve == "CVE-2025-4321"
        assert vulns[0].severity == "critical"

        # Host packages
        pkgs = await wazuh.get_host_packages("001", investigation_id=inv_id)
        assert len(pkgs) == 1
        assert pkgs[0].name == "openssl"

        # Process list triggers 401 -> automatic JWT refresh -> succeeds on retry
        procs = await wazuh.get_process_list(
            "001",
            device_asset_id="prod-web-01",
            investigation_id=inv_id,
            sync_graph=True,
        )
        assert auth_calls == 2
        assert len(procs) == 1
        assert procs[0].pid == 4192

        # FIM events
        fims = await wazuh.get_fim_events("001", investigation_id=inv_id)
        assert len(fims) == 1
        assert fims[0].file_path == "/etc/cron.d/persist"
        assert fims[0].sha256 == f"sha256:{'c' * 64}"

        # Path traversal in agent_id is blocked
        with pytest.raises(ConnectorError, match="Invalid Wazuh agent_id"):
            await wazuh.get_fim_events("../etc/passwd")

        # Knowledge Graph populated with correlated Device, Process, User, IP, Domain, CVE!
        assert await kg.get_node("Device:prod-web-01") is not None
        assert await kg.get_node("IPAddress:198.51.100.77") is not None
        assert await kg.get_node("Domain:c2.evil.example") is not None
        assert await kg.get_node("Vulnerability:CVE-2025-4321") is not None

        # OpenTelemetry spans emitted
        span_names = {s.name for s in telemetry.finished_spans()}
        assert "integration.wazuh-prod.poll_alerts" in span_names
        assert "integration.wazuh-prod.get_process_list" in span_names

        # All archived evidence records pass integrity audit
        assert len(evidence.verify_all()) >= 7
