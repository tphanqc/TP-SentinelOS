"""Unit tests for canonical subjects, InMemoryEventBus, and NatsJetStreamEventBus."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import pytest

from core.configuration import configure_telemetry, load_settings
from core.event_bus import (
    DLQ_ATTEMPTS_HEADER,
    DLQ_ORIGINAL_SUBJECT_HEADER,
    DLQ_REASON_HEADER,
    NATS_MSG_ID_HEADER,
    DeliveryContext,
    EventMessage,
    InMemoryEventBus,
    NatsJetStreamEventBus,
    Subjects,
    dead_letter_subject,
    extract_trace_context,
    subject_matches,
    validate_subject,
)


@pytest.mark.unit
def test_canonical_subjects_and_wildcard_matching() -> None:
    """Verify NATS wildcard matching (`*` and `>`) and subject validation rules."""
    assert subject_matches(Subjects.ALERTS_INGESTED, Subjects.ALERTS_INGESTED) is True
    assert subject_matches(Subjects.INVESTIGATIONS_ALL, Subjects.INVESTIGATIONS_CREATED) is True
    assert (
        subject_matches(Subjects.TRUST_APPROVALS_ALL, Subjects.TRUST_APPROVALS_REQUESTED) is True
    )
    assert subject_matches(Subjects.EXECUTION_ALL, Subjects.EXECUTION_ROLLED_BACK) is True
    assert subject_matches(Subjects.AUDIT_ALL, Subjects.AUDIT_RECORDED) is True
    assert subject_matches(Subjects.INVESTIGATIONS_ALL, Subjects.ALERTS_INGESTED) is False
    assert (
        subject_matches(Subjects.DLQ_ALL, dead_letter_subject(Subjects.ALERTS_INGESTED)) is True
    )

    with pytest.raises(ValueError, match="Wildcard"):
        validate_subject("sentinel.investigations.*", allow_wildcards=False)

    with pytest.raises(ValueError, match="final token"):
        validate_subject("sentinel.>.created", allow_wildcards=True)


@pytest.mark.unit
async def test_in_memory_bus_suppresses_duplicate_message_ids() -> None:
    """Verify duplicate publishes with identical Nats-Msg-Id are delivered only once."""
    bus = InMemoryEventBus()
    await bus.connect()
    received: list[EventMessage] = []

    async def on_alert(ctx: DeliveryContext) -> None:
        received.append(ctx.message)
        await ctx.ack()

    await bus.subscribe(Subjects.ALERTS_INGESTED, on_alert)

    first = await bus.publish(
        Subjects.ALERTS_INGESTED,
        {"alert_id": "a-1"},
        message_id="dedup-msg-001",
    )
    second = await bus.publish(
        Subjects.ALERTS_INGESTED,
        {"alert_id": "a-1"},
        message_id="dedup-msg-001",
    )
    third = await bus.publish(
        Subjects.ALERTS_INGESTED,
        {"alert_id": "a-2"},
        message_id="dedup-msg-002",
    )

    assert first.message_id == second.message_id == "dedup-msg-001"
    assert first.headers[NATS_MSG_ID_HEADER] == "dedup-msg-001"
    assert third.message_id == "dedup-msg-002"
    assert len(received) == 2
    assert [m.payload["alert_id"] for m in received] == ["a-1", "a-2"]
    await bus.close()


@pytest.mark.unit
async def test_in_memory_bus_redelivers_on_nak_and_exception_until_ack() -> None:
    """Verify at-least-once redelivery increments delivery_attempt and stops after ack."""
    bus = InMemoryEventBus()
    await bus.connect()
    attempts: list[int] = []

    async def flaky_handler(ctx: DeliveryContext) -> None:
        attempts.append(ctx.message.delivery_attempt)
        if ctx.message.delivery_attempt == 1:
            await ctx.nak("temporary db lock")
            return
        if ctx.message.delivery_attempt == 2:
            raise RuntimeError("transient connection reset")
        await ctx.ack()

    await bus.subscribe(Subjects.INVESTIGATIONS_ALL, flaky_handler, max_deliver=3)
    await bus.publish(Subjects.INVESTIGATIONS_CREATED, {"investigation_id": "inv-1"})

    assert attempts == [1, 2, 3]
    assert bus.dead_letters == []
    await bus.close()


@pytest.mark.unit
async def test_in_memory_bus_routes_to_dlq_after_max_deliver_exhausted() -> None:
    """Verify unrecoverable handler failures route to sentinel.dlq.<subject> with metadata."""
    bus = InMemoryEventBus()
    await bus.connect()
    dlq_received: list[EventMessage] = []
    attempts: list[int] = []

    async def failing_handler(ctx: DeliveryContext) -> None:
        attempts.append(ctx.message.delivery_attempt)
        await ctx.nak("corrupt event schema")

    async def on_dlq(ctx: DeliveryContext) -> None:
        dlq_received.append(ctx.message)
        await ctx.ack()

    await bus.subscribe(Subjects.ALERTS_INGESTED, failing_handler, max_deliver=3)
    await bus.subscribe(Subjects.DLQ_ALL, on_dlq, max_deliver=1)

    await bus.publish(
        Subjects.ALERTS_INGESTED,
        {"raw": "bad"},
        message_id="poison-001",
        headers={"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
    )

    assert attempts == [1, 2, 3]
    assert len(bus.dead_letters) == 1
    assert len(dlq_received) == 1

    dlq_msg = dlq_received[0]
    assert dlq_msg.subject == dead_letter_subject(Subjects.ALERTS_INGESTED)
    assert dlq_msg.headers[DLQ_ORIGINAL_SUBJECT_HEADER] == Subjects.ALERTS_INGESTED
    assert dlq_msg.headers[DLQ_ATTEMPTS_HEADER] == "3"
    assert dlq_msg.headers[DLQ_REASON_HEADER] == "corrupt event schema"
    assert (
        dlq_msg.headers["traceparent"]
        == "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    )
    await bus.close()


@pytest.mark.unit
async def test_event_bus_propagates_opentelemetry_trace_context_end_to_end() -> None:
    """Verify publisher OTel span trace_id continues seamlessly into subscriber child span."""
    settings = load_settings(env="test")
    telemetry = configure_telemetry(settings, in_memory=True)
    bus = InMemoryEventBus()
    await bus.connect()

    try:
        tracer = telemetry.get_tracer("tests.core.test_event_bus")
        subscriber_trace_ids: list[str] = []

        async def traced_subscriber(ctx: DeliveryContext) -> None:
            parent_ctx = extract_trace_context(ctx.message.headers)
            with tracer.start_as_current_span("consume.alert", context=parent_ctx) as child:
                subscriber_trace_ids.append(f"{child.get_span_context().trace_id:032x}")
            await ctx.ack()

        sub = await bus.subscribe(Subjects.ALERTS_INGESTED, traced_subscriber)

        with tracer.start_as_current_span("publish.alert") as pub_span:
            publisher_trace_id = f"{pub_span.get_span_context().trace_id:032x}"
            published = await bus.publish(Subjects.ALERTS_INGESTED, {"sid": 2024001})

        assert "traceparent" in published.headers
        assert subscriber_trace_ids == [publisher_trace_id]

        # Unsubscribe stops future deliveries
        await sub.unsubscribe()
        await bus.publish(Subjects.ALERTS_INGESTED, {"sid": 2024002})
        assert len(subscriber_trace_ids) == 1
    finally:
        await bus.close()
        telemetry.shutdown()


@dataclass
class _FakeMetadata:
    num_delivered: int


class _FakeNatsMsg:
    def __init__(
        self,
        subject: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        num_delivered: int = 1,
    ) -> None:
        self.subject = subject
        self.data = json.dumps(payload).encode("utf-8")
        self.headers: dict[str, str] | None = headers
        self._meta = _FakeMetadata(num_delivered=num_delivered)
        self.acked = False
        self.naked = False

    @property
    def metadata(self) -> _FakeMetadata:
        return self._meta

    async def ack(self) -> None:
        self.acked = True

    async def nak(self, delay: float | None = None) -> None:
        self.naked = True


class _FakeNatsSub:
    def __init__(self) -> None:
        self.unsubscribed = False

    async def unsubscribe(self) -> None:
        self.unsubscribed = True


class _FakeJetStream:
    def __init__(self) -> None:
        self.streams: list[Any] = []
        self.published: list[tuple[str, bytes, dict[str, str] | None]] = []
        self.callbacks: dict[str, Any] = {}
        self.subs: list[_FakeNatsSub] = []

    async def add_stream(self, config: Any) -> None:
        self.streams.append(config)

    async def publish(
        self,
        subject: str,
        payload: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.published.append((subject, payload, headers))

    async def subscribe(
        self,
        subject: str,
        *,
        durable: str | None = None,
        cb: Any = None,
        manual_ack: bool = True,
        config: Any = None,
    ) -> _FakeNatsSub:
        self.callbacks[subject] = cb
        sub = _FakeNatsSub()
        self.subs.append(sub)
        return sub


class _FakeNatsClient:
    def __init__(self, js: _FakeJetStream) -> None:
        self._js = js
        self.drained = False

    def jetstream(self) -> _FakeJetStream:
        return self._js

    async def drain(self) -> None:
        self.drained = True


@pytest.mark.unit
async def test_nats_jetstream_adapter_sets_idempotency_headers_and_routes_dlq() -> None:
    """Verify NatsJetStreamEventBus provisions stream, injects headers, and emits DLQ."""
    fake_js = _FakeJetStream()
    fake_client = _FakeNatsClient(fake_js)
    bus = NatsJetStreamEventBus(client=fake_client)
    await bus.connect()

    assert len(fake_js.streams) == 1
    assert fake_js.streams[0].name == "SENTINEL_EVENTS"
    assert Subjects.ALL_SENTINEL in fake_js.streams[0].subjects

    msg = await bus.publish(
        Subjects.EXECUTION_STARTED,
        {"action_id": "act-99"},
        message_id="exec-99",
    )
    assert msg.headers[NATS_MSG_ID_HEADER] == "exec-99"
    pub_subject, pub_bytes, pub_headers = fake_js.published[0]
    assert pub_subject == Subjects.EXECUTION_STARTED
    assert json.loads(pub_bytes.decode("utf-8")) == {"action_id": "act-99"}
    assert pub_headers is not None and pub_headers[NATS_MSG_ID_HEADER] == "exec-99"

    async def failing_consumer(ctx: DeliveryContext) -> None:
        raise ValueError("downstream error")

    await bus.subscribe(
        Subjects.EXECUTION_ALL,
        failing_consumer,
        durable_name="exec-worker",
        max_deliver=2,
    )

    # Simulate final delivery attempt (num_delivered == max_deliver == 2)
    raw = _FakeNatsMsg(
        subject=Subjects.EXECUTION_STARTED,
        payload={"action_id": "act-99"},
        headers={NATS_MSG_ID_HEADER: "exec-99"},
        num_delivered=2,
    )
    await fake_js.callbacks[Subjects.EXECUTION_ALL](raw)

    assert raw.naked is True
    assert len(fake_js.published) == 2
    dlq_sub, _dlq_bytes, dlq_hdrs = fake_js.published[1]
    assert dlq_sub == dead_letter_subject(Subjects.EXECUTION_STARTED)
    assert dlq_hdrs is not None
    assert dlq_hdrs[DLQ_ORIGINAL_SUBJECT_HEADER] == Subjects.EXECUTION_STARTED
    assert dlq_hdrs[DLQ_ATTEMPTS_HEADER] == "2"

    await bus.close()
    assert fake_client.drained is True
    assert fake_js.subs[0].unsubscribed is True
