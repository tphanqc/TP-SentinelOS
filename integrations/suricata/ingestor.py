"""Suricata IDS EVE JSON connector and EventBus ingestor."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx

from core.configuration.logging import get_logger
from core.configuration.telemetry import TelemetryRuntime
from core.event_bus.interface import EventBus
from core.event_bus.subjects import Subjects
from core.schemas.actions import ActionEnvironment
from core.storage.asset_inventory import AssetInventory
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import BaseIntegrationConnector, ConnectorConfig
from integrations.suricata.normalizer import (
    SuricataEveType,
    SuricataNormalizedBundle,
    normalize_eve_record,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService
from security.secrets.vault_adapter import SecretsProvider

_LOGGER = get_logger("integrations.suricata.ingestor")
_DEFAULT_EVE_TYPES: frozenset[SuricataEveType] = frozenset({"alert", "flow", "dns", "tls"})


def _read_text_lines(file_path: Path) -> list[str]:
    return file_path.read_text(encoding="utf-8").splitlines()


class SuricataConnector(BaseIntegrationConnector):
    """Read-only Suricata EVE JSON connector with EvidenceStore, KG sync, and EventBus."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        asset_inventory: AssetInventory | None = None,
        event_bus: EventBus | None = None,
        telemetry: TelemetryRuntime | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        environment: ActionEnvironment = "lab",
    ) -> None:
        super().__init__(
            config,
            secrets_provider=secrets_provider,
            evidence_store=evidence_store,
            telemetry=telemetry,
            transport=transport,
            clock=clock,
            sleep_fn=sleep_fn,
        )
        self._kg = knowledge_graph
        self._asset_inventory = asset_inventory
        self._event_bus = event_bus
        self._environment: ActionEnvironment = environment

    async def _sync_bundle_to_graph(self, bundle: SuricataNormalizedBundle) -> None:
        if self._kg is None:
            return
        for node in bundle.nodes:
            await self._kg.upsert_node(node)
        for edge in bundle.edges:
            await self._kg.upsert_edge(edge)

    async def _publish_event(self, bundle: SuricataNormalizedBundle) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            Subjects.ALERTS_INGESTED,
            bundle.event.model_dump(mode="json"),
            headers={
                "source_integration": "suricata",
                "eve_type": bundle.eve_type,
                "event_type": bundle.event.event_type,
            },
        )

    async def ingest_eve_record(
        self,
        raw_record: Mapping[str, Any],
        *,
        investigation_id: UUID | None = None,
        environment: ActionEnvironment | None = None,
        sync_graph: bool = True,
        publish_event: bool = True,
    ) -> SuricataNormalizedBundle:
        """Archive, normalize, sync to Knowledge Graph, and publish a single EVE JSON record."""
        self.enforce_capability(mode="read", operation="ingest_eve_record")
        digest, _rec = self.archive_evidence(
            raw_record,
            operation="ingest_eve_record",
            investigation_id=investigation_id,
            metadata={"eve_type": str(raw_record.get("event_type") or "other")},
        )
        bundle = normalize_eve_record(
            raw_record,
            raw_payload_hash=digest,
            asset_inventory=self._asset_inventory,
            environment=environment or self._environment,
            investigation_id=investigation_id,
        )
        if sync_graph:
            await self._sync_bundle_to_graph(bundle)
        if publish_event:
            await self._publish_event(bundle)
        return bundle

    async def ingest_eve_jsonl(
        self,
        lines: str | Iterable[str],
        *,
        event_types: frozenset[SuricataEveType] = _DEFAULT_EVE_TYPES,
        max_records: int = 10_000,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        publish_events: bool = True,
    ) -> list[SuricataNormalizedBundle]:
        """Parse newline-delimited Suricata EVE JSON records and ingest matching `event_types`."""
        self.enforce_capability(mode="read", operation="ingest_eve_jsonl")
        raw_lines = lines.splitlines() if isinstance(lines, str) else lines
        bundles: list[SuricataNormalizedBundle] = []

        for line_no, raw_line in enumerate(raw_lines, start=1):
            if len(bundles) >= max_records:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                _LOGGER.warning(
                    "suricata_malformed_eve_line",
                    extra={"connector_id": self.connector_id, "line_no": line_no},
                )
                continue
            if not isinstance(parsed, Mapping):
                continue
            eve_type_str = str(parsed.get("event_type") or "other").strip().lower()
            if event_types and eve_type_str not in event_types:
                continue
            bundle = await self.ingest_eve_record(
                parsed,
                investigation_id=investigation_id,
                sync_graph=sync_graph,
                publish_event=publish_events,
            )
            bundles.append(bundle)

        return bundles

    async def ingest_eve_file(
        self,
        eve_file: Path,
        *,
        event_types: frozenset[SuricataEveType] = _DEFAULT_EVE_TYPES,
        max_records: int = 10_000,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        publish_events: bool = True,
    ) -> list[SuricataNormalizedBundle]:
        """Read a local Suricata `eve.json` file off-thread and ingest all matching records."""
        lines = await asyncio.to_thread(_read_text_lines, eve_file)
        return await self.ingest_eve_jsonl(
            lines,
            event_types=event_types,
            max_records=max_records,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
            publish_events=publish_events,
        )

    async def poll_eve_endpoint(
        self,
        path: str = "/eve",
        *,
        since: datetime | None = None,
        event_types: frozenset[SuricataEveType] = _DEFAULT_EVE_TYPES,
        limit: int = 500,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        publish_events: bool = True,
    ) -> list[SuricataNormalizedBundle]:
        """Poll an HTTP Suricata EVE JSON endpoint via the governed BaseIntegrationConnector."""
        params: dict[str, Any] = {"limit": max(1, min(limit, 5000))}
        if since is not None:
            params["since"] = since.astimezone(UTC).isoformat()

        headers: dict[str, str] = {}
        if "api_key" in self.config.secret_refs and self._secrets_provider is not None:
            key_secret = await self.resolve_secret(
                "api_key",
                purpose="suricata_poll_eve",
                investigation_id=investigation_id,
            )
            headers["Authorization"] = f"Bearer {key_secret.reveal()}"

        response, _digest, _rec = await self.request(
            "GET",
            path,
            operation="poll_eve_endpoint",
            mode="read",
            params=params,
            headers=headers or None,
            investigation_id=investigation_id,
        )
        body = response.json()
        raw_records: list[Mapping[str, Any]] = []
        if isinstance(body, list):
            raw_records = [r for r in body if isinstance(r, Mapping)]
        elif isinstance(body, Mapping):
            records = body.get("records") or body.get("events") or []
            if isinstance(records, list):
                raw_records = [r for r in records if isinstance(r, Mapping)]

        bundles: list[SuricataNormalizedBundle] = []
        for record in raw_records:
            eve_type_str = str(record.get("event_type") or "other").strip().lower()
            if event_types and eve_type_str not in event_types:
                continue
            bundle = await self.ingest_eve_record(
                record,
                investigation_id=investigation_id,
                sync_graph=sync_graph,
                publish_event=publish_events,
            )
            bundles.append(bundle)
        return bundles
