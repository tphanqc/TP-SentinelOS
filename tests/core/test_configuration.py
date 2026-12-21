"""Unit tests for typed configuration, structured JSON logging, and OpenTelemetry."""

from __future__ import annotations

import asyncio
import io
import json
import logging

import pytest
from pydantic import SecretStr, ValidationError

from core.configuration import (
    SentinelSettings,
    bind_correlation_context,
    configure_logging,
    configure_telemetry,
    get_correlation_ids,
    get_logger,
    load_settings,
    redact_secrets,
)


@pytest.mark.unit
@pytest.mark.parametrize("profile", ["dev", "test", "lab", "prod"])
def test_settings_supports_all_profiles_with_fail_closed_defaults(profile: str) -> None:
    """Verify all four profiles initialize cleanly with fail-closed defaults."""
    settings = load_settings(env=profile)
    assert settings.env == profile
    assert settings.fail_closed is True
    assert settings.require_signed_skills is True
    assert settings.strict_egress_guard is True
    assert settings.agent_token_ttl_seconds == 300
    assert settings.execution_grant_ttl_seconds == 120


@pytest.mark.unit
def test_settings_redacts_secrets_in_repr_str_and_safe_summary() -> None:
    """Verify credentials never leak in repr(), str(), or safe_summary()."""
    settings = load_settings(
        env="dev",
        database_url=SecretStr("postgresql+asyncpg://admin:super_db_pass@db:5432/sentinel"),
        redis_url=SecretStr("redis://:super_redis_secret@redis:6379/0"),
        openai_api_key=SecretStr("sk-openai-live-secret-1234567890"),
        anthropic_api_key=SecretStr("sk-ant-live-secret-abcdef123456"),
        google_api_key=SecretStr("AIzaSySuperSecretGoogleKey9999"),
    )

    rendered = f"{settings!r}\n{settings!s}\n{json.dumps(settings.safe_summary())}"
    for leaked in (
        "super_db_pass",
        "super_redis_secret",
        "sk-openai-live-secret-1234567890",
        "sk-ant-live-secret-abcdef123456",
        "AIzaSySuperSecretGoogleKey9999",
    ):
        assert leaked not in rendered

    summary = settings.safe_summary()
    assert summary["database_url"] == "***REDACTED***"
    assert summary["openai_api_key"] == "***REDACTED***"


@pytest.mark.unit
def test_settings_enforces_fail_closed_and_profile_invariants() -> None:
    """Verify insecure configuration cliffs and zero TTLs are rejected."""
    for non_test_env in ("dev", "lab", "prod"):
        with pytest.raises(ValidationError, match="fail_closed"):
            load_settings(env=non_test_env, fail_closed=False)

    # Allowed only in isolated test profile
    test_settings = load_settings(env="test", fail_closed=False)
    assert test_settings.fail_closed is False

    with pytest.raises(ValidationError, match="require_signed_skills"):
        load_settings(env="lab", require_signed_skills=False)

    with pytest.raises(ValidationError, match="strict_egress_guard"):
        load_settings(env="prod", strict_egress_guard=False)

    with pytest.raises(ValidationError, match="SQLite"):
        load_settings(env="prod", database_url=SecretStr("sqlite+aiosqlite:///:memory:"))

    with pytest.raises(ValidationError, match="in_memory_event_bus"):
        load_settings(env="prod", in_memory_event_bus=True)

    with pytest.raises(ValidationError):
        load_settings(env="dev", agent_token_ttl_seconds=0)

    with pytest.raises(ValidationError):
        load_settings(env="dev", execution_grant_ttl_seconds=-5)

    with pytest.raises(ValidationError):
        load_settings(env="dev", opa_url="ftp://opa.local:8181")

    with pytest.raises(ValidationError):
        load_settings(env="dev", bypass_trust_engine=True)


@pytest.mark.unit
def test_settings_loads_from_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify SENTINEL_-prefixed environment variables populate typed fields."""
    monkeypatch.setenv("SENTINEL_ENV", "lab")
    monkeypatch.setenv("SENTINEL_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("SENTINEL_API_PORT", "9090")
    monkeypatch.setenv("SENTINEL_OPA_URL", "https://opa.internal:8181")

    settings = SentinelSettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.env == "lab"
    assert settings.log_level == "DEBUG"
    assert settings.api_port == 9090
    assert settings.opa_url == "https://opa.internal:8181"


@pytest.mark.unit
def test_structured_json_logging_includes_correlation_ids_and_redacts_secrets() -> None:
    """Verify JSON log lines carry correlation IDs and scrub embedded credentials."""
    buf = io.StringIO()
    configure_logging("INFO", stream=buf, logger_name="tp_sentinelos.test_json")
    logger = get_logger("test_json")

    with bind_correlation_context(
        investigation_id="inv-1001",
        workflow_id="wf-2002",
        agent_id="agent:specialist:network_security",
        trace_id="0123456789abcdef0123456789abcdef",
    ):
        logger.info(
            "Calling provider with Bearer eyJhbGciOiJFZERTQSJ9.abc.def and sk-secretkey123456789",
            extra={"tool_id": "network.flow.read", "api_key": "raw-secret-value"},
        )

    # Context cleanly reset outside scope
    assert get_correlation_ids()["investigation_id"] is None

    lines = [line for line in buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    entry = json.loads(lines[0])

    assert entry["level"] == "INFO"
    assert entry["investigation_id"] == "inv-1001"
    assert entry["workflow_id"] == "wf-2002"
    assert entry["agent_id"] == "agent:specialist:network_security"
    assert entry["trace_id"] == "0123456789abcdef0123456789abcdef"
    assert "eyJhbGciOiJFZERTQSJ9" not in entry["message"]
    assert "sk-secretkey123456789" not in entry["message"]
    assert entry["extra"]["tool_id"] == "network.flow.read"
    assert entry["extra"]["api_key"] == "***REDACTED***"


@pytest.mark.unit
def test_redact_secrets_scrubs_pem_private_keys_and_passwords() -> None:
    """Verify PEM private keys and key=value passwords are scrubbed."""
    raw = (
        "password=topsecret123 "
        "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49\n-----END PRIVATE KEY-----"
    )
    sanitized = redact_secrets(raw)
    assert "topsecret123" not in sanitized
    assert "MIGHAgEAMBMGByqGSM49" not in sanitized
    assert "***REDACTED_PRIVATE_KEY***" in sanitized


@pytest.mark.unit
async def test_correlation_context_is_isolated_across_concurrent_async_tasks() -> None:
    """Verify concurrent investigations do not leak correlation IDs across asyncio tasks."""
    buf = io.StringIO()
    configure_logging("INFO", stream=buf, logger_name="tp_sentinelos.async_iso")
    logger = logging.getLogger("tp_sentinelos.async_iso")

    async def worker(inv_id: str, agent_id: str) -> None:
        with bind_correlation_context(investigation_id=inv_id, agent_id=agent_id):
            await asyncio.sleep(0.01)
            logger.info("step executed")

    await asyncio.gather(
        worker("inv-alpha", "agent:specialist:threat_intel"),
        worker("inv-beta", "agent:specialist:endpoint_security"),
    )

    records = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
    pairs = {(r["investigation_id"], r["agent_id"]) for r in records}
    assert pairs == {
        ("inv-alpha", "agent:specialist:threat_intel"),
        ("inv-beta", "agent:specialist:endpoint_security"),
    }


@pytest.mark.unit
def test_telemetry_in_memory_tracer_and_meter_capture_spans_and_metrics() -> None:
    """Verify in-memory OTel providers capture spans, resource attrs, trace IDs, and metrics."""
    settings = load_settings(env="test", otel_service_name="tp-sentinelos-test")
    telemetry = configure_telemetry(settings, in_memory=True)

    try:
        tracer = telemetry.get_tracer("core.configuration.test")
        meter = telemetry.get_meter("core.configuration.test")
        decision_counter = meter.create_counter("sentinel_trust_decisions_total")

        buf = io.StringIO()
        configure_logging("INFO", stream=buf, logger_name="tp_sentinelos.otel_link")
        logger = logging.getLogger("tp_sentinelos.otel_link")

        with tracer.start_as_current_span("trust.authorize_action") as span:
            span.set_attribute("agent.id", "agent:specialist:network_security")
            span.set_attribute("trust.decision", "require_approval")
            decision_counter.add(1, {"outcome": "require_approval"})
            logger.info("authorization evaluated")
            expected_trace_id = f"{span.get_span_context().trace_id:032x}"

        spans = telemetry.finished_spans()
        assert len(spans) == 1
        recorded = spans[0]
        assert recorded.name == "trust.authorize_action"
        assert recorded.attributes is not None
        assert recorded.attributes["trust.decision"] == "require_approval"
        assert recorded.resource.attributes["service.name"] == "tp-sentinelos-test"
        assert recorded.resource.attributes["deployment.environment"] == "test"

        # Log line automatically picked up active OTel span trace_id
        log_entry = json.loads(buf.getvalue().splitlines()[0])
        assert log_entry["trace_id"] == expected_trace_id
        assert log_entry["span_id"] is not None

        # Verify in-memory metric counter observation
        assert telemetry.metric_reader is not None
        metrics_data = telemetry.metric_reader.get_metrics_data()
        assert metrics_data is not None
        metric_names = [
            metric.name
            for rm in metrics_data.resource_metrics
            for sm in rm.scope_metrics
            for metric in sm.metrics
        ]
        assert "sentinel_trust_decisions_total" in metric_names

        telemetry.clear()
        assert telemetry.finished_spans() == ()
    finally:
        telemetry.shutdown()
