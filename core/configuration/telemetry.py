"""OpenTelemetry tracer and meter provider setup with in-memory test support."""

from __future__ import annotations

from dataclasses import dataclass

from opentelemetry import metrics, trace
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from core.configuration.settings import SentinelSettings


@dataclass(frozen=True)
class TelemetryRuntime:
    """Container holding configured OpenTelemetry providers and optional in-memory exporters."""

    tracer_provider: TracerProvider
    meter_provider: MeterProvider
    span_exporter: InMemorySpanExporter | None = None
    metric_reader: InMemoryMetricReader | None = None

    def get_tracer(self, instrumentation_name: str) -> trace.Tracer:
        """Obtain a tracer bound to this runtime's TracerProvider."""
        return self.tracer_provider.get_tracer(instrumentation_name)

    def get_meter(self, instrumentation_name: str) -> metrics.Meter:
        """Obtain a meter bound to this runtime's MeterProvider."""
        return self.meter_provider.get_meter(instrumentation_name)

    def finished_spans(self) -> tuple[ReadableSpan, ...]:
        """Return captured spans when configured with an InMemorySpanExporter."""
        if self.span_exporter is None:
            return ()
        return self.span_exporter.get_finished_spans()

    def clear(self) -> None:
        """Clear captured in-memory spans for clean test isolation."""
        if self.span_exporter is not None:
            self.span_exporter.clear()

    def shutdown(self) -> None:
        """Flush and cleanly shut down trace and metric providers."""
        self.tracer_provider.shutdown()
        self.meter_provider.shutdown()


def build_resource(settings: SentinelSettings) -> Resource:
    """Build standard OpenTelemetry Resource attributes from `SentinelSettings`."""
    return Resource.create(
        {
            "service.name": settings.otel_service_name,
            "service.version": settings.otel_service_version,
            "deployment.environment": settings.env,
        }
    )


def configure_telemetry(
    settings: SentinelSettings,
    *,
    in_memory: bool | None = None,
    set_global: bool = False,
) -> TelemetryRuntime:
    """Configure OpenTelemetry TracerProvider and MeterProvider.

    When `in_memory` is True (or `settings.env == "test"` and `in_memory` is None),
    attaches synchronous `InMemorySpanExporter` and `InMemoryMetricReader` for
    deterministic unit/integration assertions without external collectors.
    """
    use_in_memory = (settings.env == "test") if in_memory is None else in_memory
    resource = build_resource(settings)

    tracer_provider = TracerProvider(resource=resource)
    span_exporter: InMemorySpanExporter | None = None
    metric_reader: InMemoryMetricReader | None = None

    if use_in_memory:
        span_exporter = InMemorySpanExporter()
        tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))
        metric_reader = InMemoryMetricReader()
        meter_provider = MeterProvider(resource=resource, metric_readers=[metric_reader])
    else:
        meter_provider = MeterProvider(resource=resource)

    if set_global:
        trace.set_tracer_provider(tracer_provider)
        metrics.set_meter_provider(meter_provider)

    return TelemetryRuntime(
        tracer_provider=tracer_provider,
        meter_provider=meter_provider,
        span_exporter=span_exporter,
        metric_reader=metric_reader,
    )


def current_trace_id() -> str | None:
    """Return the active 32-hex W3C trace ID, or None if no valid span is active."""
    span = trace.get_current_span()
    ctx = span.get_span_context() if span is not None else None
    if ctx is not None and ctx.is_valid:
        return f"{ctx.trace_id:032x}"
    return None
