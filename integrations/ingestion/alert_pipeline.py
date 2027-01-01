"""Real-time alert ingestion pipeline with burst deduplication, KG population & EventBus."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

from pydantic import BaseModel, ConfigDict, Field

from core.configuration.logging import get_logger
from core.event_bus.interface import (
    NATS_MSG_ID_HEADER,
    DeliveryContext,
    EventBus,
    SubscriptionHandle,
)
from core.event_bus.subjects import Subjects
from core.schemas.actions import ActionEnvironment
from core.schemas.events import AssetRef, EventSeverity, IndicatorOfCompromise, SecurityEvent
from core.schemas.evidence import compute_sha256
from core.storage.asset_inventory import AssetInventory
from core.storage.evidence_store import EvidenceStore
from integrations.suricata.normalizer import normalize_eve_record
from integrations.wazuh.normalizer import normalize_wazuh_alert
from integrations.zeek.normalizer import ZeekLogType, normalize_zeek_record
from intelligence.knowledge_graph.ontology import GraphEdge, GraphNode
from intelligence.knowledge_graph.service import KnowledgeGraphService

_LOGGER = get_logger("integrations.ingestion.alert_pipeline")
_PIPELINE_EVIDENCE_NS = UUID("2e44e39e-955f-4a47-8cf1-6f0f31e25a11")

AlertSourceType = Literal[
    "wazuh",
    "suricata",
    "zeek_conn",
    "zeek_dns",
    "zeek_http",
    "zeek_ssl",
    "security_event",
]

_SEVERITY_RANK: dict[EventSeverity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class AlertPipelineError(RuntimeError):
    """Base error raised by `AlertIngestionPipeline`."""


class WebhookAuthError(AlertPipelineError):
    """Raised when an incoming webhook fails HMAC-SHA256 signature verification."""


class AlertCluster(BaseModel):
    """Deduplicated, optionally cross-source correlated cluster of security alerts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cluster_id: UUID
    dedup_key: str
    correlation_key: str | None = None
    primary_event: SecurityEvent
    highest_severity: EventSeverity
    event_count: int = Field(ge=1)
    sources: tuple[str, ...] = Field(min_length=1)
    evidence_digests: tuple[str, ...] = Field(min_length=1)
    indicators: tuple[IndicatorOfCompromise, ...] = ()
    assets: tuple[AssetRef, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    first_seen: datetime
    last_seen: datetime
    emission_version: int = Field(default=1, ge=1)


class IngestionOutcome(BaseModel):
    """Result of ingesting a single raw alert payload through `AlertIngestionPipeline`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cluster: AlertCluster
    event: SecurityEvent
    is_new_cluster: bool
    deduplicated: bool
    cross_source_merged: bool
    severity_escalated: bool
    published_to_bus: bool
    kg_nodes_upserted: int = Field(default=0, ge=0)
    kg_edges_upserted: int = Field(default=0, ge=0)


class AlertPipelineMetrics(BaseModel):
    """Operational telemetry snapshot for `AlertIngestionPipeline`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_received: int = Field(default=0, ge=0)
    clusters_created: int = Field(default=0, ge=0)
    deduplicated_burst_events: int = Field(default=0, ge=0)
    cross_source_merges: int = Field(default=0, ge=0)
    events_published: int = Field(default=0, ge=0)
    kg_nodes_upserted: int = Field(default=0, ge=0)
    kg_edges_upserted: int = Field(default=0, ge=0)
    rejected_webhooks: int = Field(default=0, ge=0)


def compute_webhook_signature(raw_body: bytes, secret: str) -> str:
    """Compute canonical `sha256=<hex>` HMAC-SHA256 webhook signature."""
    mac = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def _primary_asset_key(event: SecurityEvent) -> str:
    if event.assets:
        return event.assets[0].asset_id.lower()
    return "unknown-asset"


def _primary_indicator_key(event: SecurityEvent) -> str:
    # Prefer IP or domain IOCs for stable cross-source correlation
    for ioc in event.indicators:
        if ioc.ioc_type in {"ip", "domain"}:
            return f"{ioc.ioc_type}:{ioc.value.lower()}"
    if event.indicators:
        first = event.indicators[0]
        return f"{first.ioc_type}:{first.value.lower()}"
    return "none"


def _rule_or_signature_key(event: SecurityEvent) -> str:
    meta = event.metadata
    for key in ("wazuh_rule_id", "signature_id", "eve_type", "zeek_log_type"):
        val = meta.get(key)
        if val is not None and str(val).strip():
            return f"{key}={val}"
    return event.title.lower()[:64]


def _build_dedup_key(event: SecurityEvent) -> str:
    return "|".join(
        [
            event.source_integration.lower(),
            event.event_type.lower(),
            _primary_asset_key(event),
            _primary_indicator_key(event),
            _rule_or_signature_key(event),
        ]
    )


def _build_cross_source_key(event: SecurityEvent) -> str | None:
    asset = _primary_asset_key(event)
    ioc = _primary_indicator_key(event)
    if asset == "unknown-asset" or ioc == "none":
        return None
    if not (ioc.startswith("ip:") or ioc.startswith("domain:")):
        return None
    return f"entity|{asset}|{ioc}"


class AlertIngestionPipeline:
    """Real-time webhook/stream ingestion pipeline with dedup clustering, KG & EventBus."""

    def __init__(
        self,
        *,
        event_bus: EventBus | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        evidence_store: EvidenceStore | None = None,
        asset_inventory: AssetInventory | None = None,
        environment: ActionEnvironment = "lab",
        dedup_window_seconds: float = 300.0,
        correlate_across_sources: bool = True,
        webhook_secret: str | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._event_bus = event_bus
        self._kg = knowledge_graph
        self._evidence_store = evidence_store
        self._asset_inventory = asset_inventory
        self._environment: ActionEnvironment = environment
        self._dedup_window = timedelta(seconds=max(1.0, dedup_window_seconds))
        self._correlate_across_sources = correlate_across_sources
        self._webhook_secret = webhook_secret
        self._clock = clock or (lambda: datetime.now(UTC))

        # Active clusters indexed by cluster_id, dedup_key, and cross-source correlation key
        self._clusters: dict[UUID, AlertCluster] = {}
        self._by_dedup_key: dict[str, UUID] = {}
        self._by_corr_key: dict[str, UUID] = {}

        # Telemetry counters
        self._total_received = 0
        self._clusters_created = 0
        self._deduplicated_burst_events = 0
        self._cross_source_merges = 0
        self._events_published = 0
        self._kg_nodes_upserted = 0
        self._kg_edges_upserted = 0
        self._rejected_webhooks = 0

    def metrics(self) -> AlertPipelineMetrics:
        """Return a snapshot of pipeline ingestion, deduplication, and KG counters."""
        return AlertPipelineMetrics(
            total_received=self._total_received,
            clusters_created=self._clusters_created,
            deduplicated_burst_events=self._deduplicated_burst_events,
            cross_source_merges=self._cross_source_merges,
            events_published=self._events_published,
            kg_nodes_upserted=self._kg_nodes_upserted,
            kg_edges_upserted=self._kg_edges_upserted,
            rejected_webhooks=self._rejected_webhooks,
        )

    def get_cluster(self, cluster_id: UUID) -> AlertCluster | None:
        """Return an active or historical `AlertCluster` by ID."""
        return self._clusters.get(cluster_id)

    def list_active_clusters(self, *, now: datetime | None = None) -> list[AlertCluster]:
        """Return clusters whose `last_seen` falls within the active rolling dedup window."""
        ref = now or self._clock()
        cutoff = ref - self._dedup_window
        return sorted(
            [c for c in self._clusters.values() if c.last_seen >= cutoff],
            key=lambda c: c.last_seen,
            reverse=True,
        )

    def _verify_webhook_signature(
        self,
        raw_bytes: bytes,
        signature: str | None,
    ) -> None:
        if self._webhook_secret is None:
            return
        if not signature or not signature.strip():
            self._rejected_webhooks += 1
            msg = "Missing webhook HMAC-SHA256 signature"
            raise WebhookAuthError(msg)
        expected = compute_webhook_signature(raw_bytes, self._webhook_secret)
        if not hmac.compare_digest(signature.strip().lower(), expected.lower()):
            self._rejected_webhooks += 1
            msg = "Invalid webhook HMAC-SHA256 signature"
            raise WebhookAuthError(msg)

    def _archive_raw(
        self,
        source: AlertSourceType,
        raw_bytes: bytes,
        *,
        investigation_id: UUID | None,
    ) -> str:
        digest = compute_sha256(raw_bytes)
        if self._evidence_store is None:
            return digest
        effective_inv = investigation_id or uuid5(_PIPELINE_EVIDENCE_NS, f"pipeline:{source}")
        rec = self._evidence_store.put(
            raw_bytes,
            investigation_id=effective_inv,
            source_tool=f"alert_pipeline.{source}",
            collected_by="integration:alert_pipeline",
            content_type="application/json",
            metadata={"alert_source": source},
        )
        return rec.digest

    def _normalize_payload(
        self,
        source: AlertSourceType,
        payload: Mapping[str, Any],
        *,
        raw_payload_hash: str,
        investigation_id: UUID | None,
    ) -> tuple[SecurityEvent, tuple[GraphNode, ...], tuple[GraphEdge, ...]]:
        if source == "wazuh":
            wb = normalize_wazuh_alert(
                payload,
                raw_payload_hash=raw_payload_hash,
                environment=self._environment,
                investigation_id=investigation_id,
            )
            return wb.event, wb.nodes, wb.edges

        if source == "suricata":
            sb = normalize_eve_record(
                payload,
                raw_payload_hash=raw_payload_hash,
                asset_inventory=self._asset_inventory,
                environment=self._environment,
                investigation_id=investigation_id,
            )
            return sb.event, sb.nodes, sb.edges

        if source.startswith("zeek_"):
            log_type_str = source.split("_", 1)[1]
            zeek_map: dict[str, ZeekLogType] = {
                "conn": "conn",
                "dns": "dns",
                "http": "http",
                "ssl": "ssl",
            }
            zb = normalize_zeek_record(
                zeek_map[log_type_str],
                payload,
                raw_payload_hash=raw_payload_hash,
                asset_inventory=self._asset_inventory,
                environment=self._environment,
                investigation_id=investigation_id,
            )
            return zb.event, zb.nodes, zb.edges

        # Pre-normalized SecurityEvent dictionary
        event = SecurityEvent.model_validate(payload)
        return event, (), ()

    async def _upsert_kg(
        self,
        nodes: tuple[GraphNode, ...],
        edges: tuple[GraphEdge, ...],
    ) -> tuple[int, int]:
        if self._kg is None:
            return 0, 0
        for node in nodes:
            await self._kg.upsert_node(node)
        for edge in edges:
            await self._kg.upsert_edge(edge)
        self._kg_nodes_upserted += len(nodes)
        self._kg_edges_upserted += len(edges)
        return len(nodes), len(edges)

    async def _publish_cluster_event(self, cluster: AlertCluster) -> bool:
        if self._event_bus is None:
            return False
        payload = {
            "cluster_id": str(cluster.cluster_id),
            "dedup_key": cluster.dedup_key,
            "correlation_key": cluster.correlation_key,
            "event_count": cluster.event_count,
            "highest_severity": cluster.highest_severity,
            "sources": list(cluster.sources),
            "evidence_digests": list(cluster.evidence_digests),
            "first_seen": cluster.first_seen.isoformat(),
            "last_seen": cluster.last_seen.isoformat(),
            "event": cluster.primary_event.model_dump(mode="json"),
        }
        await self._event_bus.publish(
            Subjects.ALERTS_INGESTED,
            payload,
            headers={
                NATS_MSG_ID_HEADER: f"cluster:{cluster.cluster_id}:v{cluster.emission_version}",
                "source_integration": cluster.primary_event.source_integration,
                "highest_severity": cluster.highest_severity,
            },
        )
        self._events_published += 1
        return True

    async def ingest_webhook(
        self,
        source: AlertSourceType,
        payload: Mapping[str, Any] | bytes,
        *,
        signature: str | None = None,
        investigation_id: UUID | None = None,
    ) -> IngestionOutcome:
        """Validate, archive, normalize, cluster-deduplicate, KG-populate, and emit an alert."""
        if isinstance(payload, bytes):
            raw_bytes = payload
            self._verify_webhook_signature(raw_bytes, signature)
            decoded = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(decoded, Mapping):
                msg = "Webhook payload JSON must be an object"
                raise AlertPipelineError(msg)
            payload_map: Mapping[str, Any] = decoded
        else:
            raw_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self._verify_webhook_signature(raw_bytes, signature)
            payload_map = payload

        self._total_received += 1
        digest = self._archive_raw(source, raw_bytes, investigation_id=investigation_id)
        event, nodes, edges = self._normalize_payload(
            source,
            payload_map,
            raw_payload_hash=digest,
            investigation_id=investigation_id,
        )
        nodes_up, edges_up = await self._upsert_kg(nodes, edges)

        dedup_key = _build_dedup_key(event)
        corr_key = _build_cross_source_key(event) if self._correlate_across_sources else None
        event_ts = event.occurred_at

        # Check active exact burst cluster first, then cross-source correlation cluster
        existing: AlertCluster | None = None
        cross_merged = False

        cand_id = self._by_dedup_key.get(dedup_key)
        if cand_id is not None:
            cand = self._clusters.get(cand_id)
            if cand is not None and (event_ts - cand.last_seen) <= self._dedup_window:
                existing = cand

        if existing is None and corr_key is not None:
            corr_id = self._by_corr_key.get(corr_key)
            if corr_id is not None:
                cand = self._clusters.get(corr_id)
                if cand is not None and (event_ts - cand.last_seen) <= self._dedup_window:
                    existing = cand
                    cross_merged = event.source_integration not in cand.sources

        if existing is None:
            cluster = AlertCluster(
                cluster_id=uuid4(),
                dedup_key=dedup_key,
                correlation_key=corr_key,
                primary_event=event,
                highest_severity=event.severity,
                event_count=1,
                sources=(event.source_integration,),
                evidence_digests=(event.raw_payload_hash,),
                indicators=event.indicators,
                assets=event.assets,
                mitre_techniques=event.mitre_techniques,
                first_seen=event_ts,
                last_seen=event_ts,
                emission_version=1,
            )
            self._clusters[cluster.cluster_id] = cluster
            self._by_dedup_key[dedup_key] = cluster.cluster_id
            if corr_key is not None:
                self._by_corr_key[corr_key] = cluster.cluster_id
            self._clusters_created += 1
            published = await self._publish_cluster_event(cluster)
            return IngestionOutcome(
                cluster=cluster,
                event=event,
                is_new_cluster=True,
                deduplicated=False,
                cross_source_merged=False,
                severity_escalated=False,
                published_to_bus=published,
                kg_nodes_upserted=nodes_up,
                kg_edges_upserted=edges_up,
            )

        # Merge into existing active cluster
        prev_rank = _SEVERITY_RANK[existing.highest_severity]
        new_rank = _SEVERITY_RANK[event.severity]
        escalated = new_rank > prev_rank
        highest_sev: EventSeverity = event.severity if escalated else existing.highest_severity
        primary_ev = event if escalated else existing.primary_event

        merged_sources = tuple(dict.fromkeys([*existing.sources, event.source_integration]))
        merged_digests = tuple(dict.fromkeys([*existing.evidence_digests, event.raw_payload_hash]))
        ioc_map = {
            (i.ioc_type, i.value.lower()): i
            for i in [*existing.indicators, *event.indicators]
        }
        merged_iocs = tuple(ioc_map.values())
        merged_assets = tuple(
            {a.asset_id: a for a in [*existing.assets, *event.assets]}.values()
        )
        merged_mitre = tuple(dict.fromkeys([*existing.mitre_techniques, *event.mitre_techniques]))

        should_publish = escalated or cross_merged
        next_version = existing.emission_version + (1 if should_publish else 0)

        updated = AlertCluster(
            cluster_id=existing.cluster_id,
            dedup_key=existing.dedup_key,
            correlation_key=existing.correlation_key or corr_key,
            primary_event=primary_ev,
            highest_severity=highest_sev,
            event_count=existing.event_count + 1,
            sources=merged_sources,
            evidence_digests=merged_digests,
            indicators=merged_iocs,
            assets=merged_assets,
            mitre_techniques=merged_mitre,
            first_seen=min(existing.first_seen, event_ts),
            last_seen=max(existing.last_seen, event_ts),
            emission_version=next_version,
        )
        self._clusters[updated.cluster_id] = updated
        self._by_dedup_key[dedup_key] = updated.cluster_id
        if corr_key is not None:
            self._by_corr_key[corr_key] = updated.cluster_id

        if cross_merged:
            self._cross_source_merges += 1
        else:
            self._deduplicated_burst_events += 1

        published = await self._publish_cluster_event(updated) if should_publish else False
        return IngestionOutcome(
            cluster=updated,
            event=event,
            is_new_cluster=False,
            deduplicated=not cross_merged,
            cross_source_merged=cross_merged,
            severity_escalated=escalated,
            published_to_bus=published,
            kg_nodes_upserted=nodes_up,
            kg_edges_upserted=edges_up,
        )

    async def ingest_batch(
        self,
        source: AlertSourceType,
        payloads: Iterable[Mapping[str, Any]],
        *,
        investigation_id: UUID | None = None,
    ) -> list[IngestionOutcome]:
        """Ingest a batch of raw alert payloads from a single source."""
        outcomes: list[IngestionOutcome] = []
        for item in payloads:
            outcomes.append(
                await self.ingest_webhook(source, item, investigation_id=investigation_id)
            )
        return outcomes

    async def subscribe_stream(
        self,
        *,
        subject: str = "sentinel.raw.alerts.>",
        default_source: AlertSourceType = "wazuh",
        durable_name: str = "alert-ingestion-pipeline",
    ) -> SubscriptionHandle:
        """Subscribe to a raw telemetry EventBus stream and process incoming alerts."""
        if self._event_bus is None:
            msg = "AlertIngestionPipeline requires an EventBus to subscribe to streams"
            raise AlertPipelineError(msg)

        valid_sources: dict[str, AlertSourceType] = {
            "wazuh": "wazuh",
            "suricata": "suricata",
            "zeek_conn": "zeek_conn",
            "zeek_dns": "zeek_dns",
            "zeek_http": "zeek_http",
            "zeek_ssl": "zeek_ssl",
            "security_event": "security_event",
        }

        async def _handle_message(ctx: DeliveryContext) -> None:
            msg_payload = ctx.message.payload
            headers = ctx.message.headers
            raw_source = str(
                headers.get("alert_source")
                or ctx.message.subject.rsplit(".", 1)[-1]
                or default_source
            ).lower()
            source = valid_sources.get(raw_source, default_source)
            try:
                await self.ingest_webhook(source, msg_payload)
                await ctx.ack()
            except Exception as exc:  # pragma: no cover - defensive nak path
                _LOGGER.warning(
                    "alert_stream_ingest_failed",
                    extra={"subject": ctx.message.subject, "error": str(exc)},
                )
                await ctx.nak(reason=str(exc))

        return await self._event_bus.subscribe(
            subject,
            _handle_message,
            durable_name=durable_name,
        )
