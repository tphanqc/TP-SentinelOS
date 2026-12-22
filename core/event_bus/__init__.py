"""Event streaming abstraction (NATS JetStream and deterministic in-memory bus)."""

from core.event_bus.interface import (
    DLQ_ATTEMPTS_HEADER,
    DLQ_ORIGINAL_SUBJECT_HEADER,
    DLQ_REASON_HEADER,
    NATS_MSG_ID_HEADER,
    DeliveryContext,
    EventBus,
    EventMessage,
    MessageHandler,
    SubscriptionHandle,
    extract_trace_context,
    inject_trace_headers,
)
from core.event_bus.memory_bus import (
    InMemoryDeliveryContext,
    InMemoryEventBus,
    InMemorySubscriptionHandle,
)
from core.event_bus.nats_bus import (
    NatsDeliveryContext,
    NatsJetStreamEventBus,
    NatsSubscriptionHandle,
)
from core.event_bus.subjects import (
    Subjects,
    dead_letter_subject,
    subject_matches,
    validate_subject,
)

__all__ = [
    "DLQ_ATTEMPTS_HEADER",
    "DLQ_ORIGINAL_SUBJECT_HEADER",
    "DLQ_REASON_HEADER",
    "NATS_MSG_ID_HEADER",
    "DeliveryContext",
    "EventBus",
    "EventMessage",
    "InMemoryDeliveryContext",
    "InMemoryEventBus",
    "InMemorySubscriptionHandle",
    "MessageHandler",
    "NatsDeliveryContext",
    "NatsJetStreamEventBus",
    "NatsSubscriptionHandle",
    "Subjects",
    "SubscriptionHandle",
    "dead_letter_subject",
    "extract_trace_context",
    "inject_trace_headers",
    "subject_matches",
    "validate_subject",
]
