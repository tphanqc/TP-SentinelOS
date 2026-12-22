"""NATS JetStream EventBus adapter with idempotency headers, DLQ, and OTel propagation."""

from __future__ import annotations

import json
from typing import Any, Protocol
from uuid import uuid4

import nats
from nats.js.api import ConsumerConfig, StreamConfig

from core.event_bus.interface import (
    DLQ_ATTEMPTS_HEADER,
    DLQ_ORIGINAL_SUBJECT_HEADER,
    DLQ_REASON_HEADER,
    NATS_MSG_ID_HEADER,
    EventMessage,
    MessageHandler,
    inject_trace_headers,
)
from core.event_bus.subjects import Subjects, dead_letter_subject, validate_subject


class _NatsMsgLike(Protocol):
    subject: str
    data: bytes
    headers: dict[str, str] | None

    @property
    def metadata(self) -> Any: ...

    async def ack(self) -> None: ...

    async def nak(self, delay: float | None = None) -> None: ...


class _NatsSubLike(Protocol):
    async def unsubscribe(self) -> None: ...


class _JetStreamLike(Protocol):
    async def add_stream(self, config: Any) -> Any: ...

    async def publish(
        self,
        subject: str,
        payload: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> Any: ...

    async def subscribe(
        self,
        subject: str,
        *,
        durable: str | None = None,
        cb: Any = None,
        manual_ack: bool = True,
        config: Any = None,
    ) -> _NatsSubLike: ...


class _NatsClientLike(Protocol):
    def jetstream(self) -> _JetStreamLike: ...

    async def drain(self) -> None: ...


class NatsDeliveryContext:
    """DeliveryContext backed by a real or stub NATS JetStream message."""

    def __init__(self, message: EventMessage, raw_msg: _NatsMsgLike) -> None:
        self._message = message
        self._raw_msg = raw_msg
        self._acked = False
        self._naked = False
        self.nak_reason: str | None = None

    @property
    def message(self) -> EventMessage:
        return self._message

    @property
    def is_acked(self) -> bool:
        return self._acked

    @property
    def is_naked(self) -> bool:
        return self._naked

    async def ack(self) -> None:
        await self._raw_msg.ack()
        self._acked = True

    async def nak(self, reason: str | None = None) -> None:
        await self._raw_msg.nak()
        self._naked = True
        self.nak_reason = reason


class NatsSubscriptionHandle:
    """SubscriptionHandle wrapping a NATS JetStream subscription."""

    def __init__(self, subject_pattern: str, raw_sub: _NatsSubLike) -> None:
        self._subject_pattern = subject_pattern
        self._raw_sub = raw_sub

    @property
    def subject_pattern(self) -> str:
        return self._subject_pattern

    async def unsubscribe(self) -> None:
        await self._raw_sub.unsubscribe()


class NatsJetStreamEventBus:
    """Production NATS JetStream adapter enforcing idempotency and OTel trace headers."""

    def __init__(
        self,
        nats_url: str = "nats://127.0.0.1:4222",
        *,
        stream_name: str = "SENTINEL_EVENTS",
        duplicate_window_seconds: float = 120.0,
        client: _NatsClientLike | None = None,
    ) -> None:
        self._nats_url = nats_url
        self._stream_name = stream_name
        self._duplicate_window_seconds = duplicate_window_seconds
        self._client: _NatsClientLike | None = client
        self._js: _JetStreamLike | None = client.jetstream() if client is not None else None
        self._subscriptions: list[NatsSubscriptionHandle] = []

    def _require_js(self) -> _JetStreamLike:
        if self._js is None:
            msg = "NatsJetStreamEventBus is not connected; call connect() first"
            raise RuntimeError(msg)
        return self._js

    async def connect(self) -> None:
        if self._client is None:
            self._client = await nats.connect(servers=[self._nats_url])
        self._js = self._client.jetstream()
        await self._js.add_stream(
            StreamConfig(
                name=self._stream_name,
                subjects=[Subjects.ALL_SENTINEL],
                duplicate_window=self._duplicate_window_seconds,
            )
        )

    async def close(self) -> None:
        for sub in list(self._subscriptions):
            await sub.unsubscribe()
        self._subscriptions.clear()
        if self._client is not None:
            await self._client.drain()
        self._client = None
        self._js = None

    async def publish(
        self,
        subject: str,
        payload: dict[str, Any],
        *,
        message_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> EventMessage:
        js = self._require_js()
        clean_subject = validate_subject(subject, allow_wildcards=False)
        msg_id = message_id or (headers or {}).get(NATS_MSG_ID_HEADER) or str(uuid4())

        merged_headers = inject_trace_headers(headers)
        merged_headers[NATS_MSG_ID_HEADER] = msg_id

        event_msg = EventMessage(
            message_id=msg_id,
            subject=clean_subject,
            payload=dict(payload),
            headers=merged_headers,
            delivery_attempt=1,
        )
        encoded = json.dumps(event_msg.payload, separators=(",", ":"), default=str).encode("utf-8")
        await js.publish(clean_subject, encoded, headers=merged_headers)
        return event_msg

    async def subscribe(
        self,
        subject_pattern: str,
        handler: MessageHandler,
        *,
        durable_name: str | None = None,
        max_deliver: int = 3,
    ) -> NatsSubscriptionHandle:
        js = self._require_js()
        clean_pattern = validate_subject(subject_pattern, allow_wildcards=True)
        if max_deliver < 1:
            msg = "max_deliver must be at least 1"
            raise ValueError(msg)

        async def _callback(raw_msg: _NatsMsgLike) -> None:
            raw_headers = dict(raw_msg.headers or {})
            msg_id = raw_headers.get(NATS_MSG_ID_HEADER) or str(uuid4())
            num_delivered = 1
            try:
                meta = raw_msg.metadata
                if meta is not None and hasattr(meta, "num_delivered"):
                    num_delivered = max(1, int(meta.num_delivered))
            except Exception:
                num_delivered = 1

            decoded_payload: dict[str, Any] = json.loads(raw_msg.data.decode("utf-8"))
            event_msg = EventMessage(
                message_id=msg_id,
                subject=raw_msg.subject,
                payload=decoded_payload,
                headers=raw_headers,
                delivery_attempt=num_delivered,
            )
            ctx = NatsDeliveryContext(event_msg, raw_msg)
            failure_reason: str | None = None

            try:
                await handler(ctx)
            except Exception as exc:
                failure_reason = f"{type(exc).__name__}: {exc}"
                if not ctx.is_naked:
                    await ctx.nak(reason=failure_reason)

            if ctx.is_acked and not ctx.is_naked:
                return

            if not ctx.is_naked:
                failure_reason = "handler returned without acknowledging delivery"
                await ctx.nak(reason=failure_reason)

            if num_delivered >= max_deliver and not event_msg.subject.startswith(
                f"{Subjects.DLQ_PREFIX}."
            ):
                dlq_headers = dict(event_msg.headers)
                dlq_headers[DLQ_ORIGINAL_SUBJECT_HEADER] = event_msg.subject
                dlq_headers[DLQ_ATTEMPTS_HEADER] = str(num_delivered)
                dlq_headers[DLQ_REASON_HEADER] = ctx.nak_reason or failure_reason or "max retries"
                await self.publish(
                    dead_letter_subject(event_msg.subject),
                    event_msg.payload,
                    message_id=f"dlq:{event_msg.message_id}",
                    headers=dlq_headers,
                )

        raw_sub = await js.subscribe(
            clean_pattern,
            durable=durable_name,
            cb=_callback,
            manual_ack=True,
            config=ConsumerConfig(max_deliver=max_deliver),
        )
        handle = NatsSubscriptionHandle(clean_pattern, raw_sub)
        self._subscriptions.append(handle)
        return handle
