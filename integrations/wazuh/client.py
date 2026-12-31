"""Wazuh SIEM/EDR integration connector built on `BaseIntegrationConnector`."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx

from core.configuration.telemetry import TelemetryRuntime
from core.event_bus.interface import EventBus
from core.event_bus.subjects import Subjects
from core.schemas.actions import ActionEnvironment
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import (
    BaseIntegrationConnector,
    ConnectorConfig,
    ConnectorError,
    ConnectorHealth,
    ConnectorRequestError,
)
from integrations.wazuh.normalizer import (
    WazuhAgentStatus,
    WazuhFimEvent,
    WazuhNormalizedBundle,
    WazuhPackageRecord,
    WazuhProcessRecord,
    WazuhVulnerabilityRecord,
    normalize_wazuh_alert,
    parse_agent_status,
    parse_fim_event,
    parse_package_record,
    parse_process_record,
    parse_vulnerability_record,
)
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    EdgeType,
    GraphEdge,
    NodeLabel,
    ProcessNode,
    VulnerabilityNode,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService
from security.secrets.vault_adapter import SecretsProvider

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _validate_agent_id(agent_id: str) -> str:
    cleaned = agent_id.strip()
    if not cleaned or ".." in cleaned or not _AGENT_ID_RE.match(cleaned):
        msg = f"Invalid Wazuh agent_id (possible path traversal or bad characters): {agent_id!r}"
        raise ConnectorError(msg)
    return cleaned


def _extract_affected_items(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    data = payload.get("data")
    if isinstance(data, Mapping):
        items = data.get("affected_items")
        if isinstance(items, list):
            return [it for it in items if isinstance(it, Mapping)]
    alerts = payload.get("alerts")
    if isinstance(alerts, list):
        return [it for it in alerts if isinstance(it, Mapping)]
    return []


class WazuhConnector(BaseIntegrationConnector):
    """Read-only-by-default Wazuh SIEM/EDR connector with JWT auth, EvidenceStore, and KG sync."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        event_bus: EventBus | None = None,
        telemetry: TelemetryRuntime | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        environment: ActionEnvironment = "lab",
        token_ttl_seconds: float = 840.0,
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
        self._event_bus = event_bus
        self._environment: ActionEnvironment = environment
        self._token_ttl_seconds = token_ttl_seconds
        self._jwt_token: str | None = None
        self._jwt_expires_at: float = 0.0

    # ------------------------------------------------------------------
    # Wazuh Manager JWT Authentication (isolated via SecretsProvider)
    # ------------------------------------------------------------------

    async def _ensure_jwt(
        self,
        *,
        force_refresh: bool = False,
        investigation_id: UUID | None = None,
    ) -> str:
        now = self._clock()
        if not force_refresh and self._jwt_token is not None and now < self._jwt_expires_at:
            return self._jwt_token

        username_secret = await self.resolve_secret(
            "username",
            purpose="wazuh_jwt_authenticate",
            investigation_id=investigation_id,
        )
        password_secret = await self.resolve_secret(
            "password",
            purpose="wazuh_jwt_authenticate",
            investigation_id=investigation_id,
        )

        response, _digest, _record = await self.request(
            "POST",
            "/security/user/authenticate",
            operation="authenticate",
            mode="read",
            auth=(username_secret.reveal(), password_secret.reveal()),
            archive_response=False,
            investigation_id=investigation_id,
        )
        body = response.json()
        token = (body.get("data") or {}).get("token") if isinstance(body, Mapping) else None
        if not isinstance(token, str) or not token.strip():
            msg = "Wazuh authentication response missing JWT token"
            raise ConnectorRequestError(msg, status_code=response.status_code, retryable=False)

        self._jwt_token = token.strip()
        self._jwt_expires_at = self._clock() + self._token_ttl_seconds
        return self._jwt_token

    async def _authed_get_json(
        self,
        path: str,
        *,
        operation: str,
        params: Mapping[str, Any] | None = None,
        investigation_id: UUID | None = None,
        archive_response: bool = True,
    ) -> tuple[dict[str, Any], str]:
        token = await self._ensure_jwt(investigation_id=investigation_id)
        try:
            response, digest, _rec = await self.request(
                "GET",
                path,
                operation=operation,
                mode="read",
                params=params,
                headers={"Authorization": f"Bearer {token}"},
                archive_response=archive_response,
                investigation_id=investigation_id,
            )
        except ConnectorRequestError as exc:
            if exc.status_code == 401:
                # Refresh expired/rotated JWT once and retry
                self._jwt_token = None
                fresh_token = await self._ensure_jwt(
                    force_refresh=True,
                    investigation_id=investigation_id,
                )
                response, digest, _rec = await self.request(
                    "GET",
                    path,
                    operation=operation,
                    mode="read",
                    params=params,
                    headers={"Authorization": f"Bearer {fresh_token}"},
                    archive_response=archive_response,
                    investigation_id=investigation_id,
                )
            else:
                raise

        parsed = response.json()
        if not isinstance(parsed, dict):
            msg = f"Expected JSON object from Wazuh {operation}, got {type(parsed).__name__}"
            raise ConnectorRequestError(msg, status_code=response.status_code, retryable=False)
        return parsed, digest

    # ------------------------------------------------------------------
    # Knowledge Graph & EventBus Helpers
    # ------------------------------------------------------------------

    async def _sync_bundle_to_graph(self, bundle: WazuhNormalizedBundle) -> None:
        if self._kg is None:
            return
        for node in bundle.nodes:
            await self._kg.upsert_node(node)
        for edge in bundle.edges:
            await self._kg.upsert_edge(edge)

    async def _publish_event(self, bundle: WazuhNormalizedBundle) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            Subjects.ALERTS_INGESTED,
            bundle.event.model_dump(mode="json"),
            headers={"source_integration": "wazuh", "event_type": bundle.event.event_type},
        )

    # ------------------------------------------------------------------
    # Public Wazuh SIEM/EDR API Operations
    # ------------------------------------------------------------------

    async def health_check(self) -> ConnectorHealth:
        """Query Wazuh Manager `/manager/info` to verify live API & auth health."""
        try:
            payload, _digest = await self._authed_get_json(
                "/manager/info",
                operation="health_check",
                archive_response=False,
            )
            items = _extract_affected_items(payload)
            version = str(items[0].get("version", "")) if items else ""
            return ConnectorHealth(
                connector_id=self.connector_id,
                integration_type=self.integration_type,
                status="healthy",
                circuit_state=self.circuit_state,
                consecutive_failures=self._consecutive_failures,
                detail=f"Wazuh Manager reachable ({version})" if version else "Wazuh reachable",
            )
        except ConnectorError as exc:
            base = await super().health_check()
            return ConnectorHealth(
                connector_id=self.connector_id,
                integration_type=self.integration_type,
                status="circuit_open" if base.status == "circuit_open" else "unhealthy",
                circuit_state=self.circuit_state,
                consecutive_failures=self._consecutive_failures,
                detail=str(exc),
            )

    async def list_agents(
        self,
        *,
        status: str | None = None,
        limit: int = 100,
        investigation_id: UUID | None = None,
    ) -> list[WazuhAgentStatus]:
        """List registered Wazuh endpoint agents and their current status."""
        params: dict[str, Any] = {"limit": max(1, min(limit, 1000))}
        if status:
            params["status"] = status
        payload, _digest = await self._authed_get_json(
            "/agents",
            operation="list_agents",
            params=params,
            investigation_id=investigation_id,
        )
        return [parse_agent_status(item) for item in _extract_affected_items(payload)]

    async def get_agent_status(
        self,
        agent_id: str,
        *,
        investigation_id: UUID | None = None,
    ) -> WazuhAgentStatus | None:
        """Retrieve status and OS metadata for a single Wazuh agent."""
        clean_id = _validate_agent_id(agent_id)
        payload, _digest = await self._authed_get_json(
            "/agents",
            operation="get_agent_status",
            params={"agents_list": clean_id},
            investigation_id=investigation_id,
        )
        items = _extract_affected_items(payload)
        return parse_agent_status(items[0]) if items else None

    async def ingest_alert(
        self,
        raw_alert: Mapping[str, Any],
        *,
        investigation_id: UUID | None = None,
        environment: ActionEnvironment | None = None,
        sync_graph: bool = True,
        publish_event: bool = False,
    ) -> WazuhNormalizedBundle:
        """Archive a raw Wazuh JSON alert into `EvidenceStore` and normalize to `SecurityEvent`."""
        self.enforce_capability(mode="read", operation="ingest_alert")
        digest, _rec = self.archive_evidence(
            raw_alert,
            operation="ingest_alert",
            investigation_id=investigation_id,
            metadata={"wazuh_alert_id": str(raw_alert.get("id") or "")},
        )
        bundle = normalize_wazuh_alert(
            raw_alert,
            raw_payload_hash=digest,
            environment=environment or self._environment,
            investigation_id=investigation_id,
        )
        if sync_graph:
            await self._sync_bundle_to_graph(bundle)
        if publish_event:
            await self._publish_event(bundle)
        return bundle

    async def poll_alerts(
        self,
        *,
        since: datetime | None = None,
        min_level: int = 0,
        agent_id: str | None = None,
        limit: int = 100,
        alerts_path: str = "/alerts",
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        publish_events: bool = False,
    ) -> list[WazuhNormalizedBundle]:
        """Poll alerts from Wazuh, archive raw evidence, normalize, and sync Knowledge Graph."""
        params: dict[str, Any] = {"limit": max(1, min(limit, 1000))}
        if since is not None:
            params["since"] = since.astimezone(UTC).isoformat()
        if min_level > 0:
            params["min_level"] = min_level
        if agent_id is not None:
            params["agent_id"] = _validate_agent_id(agent_id)

        payload, _batch_digest = await self._authed_get_json(
            alerts_path,
            operation="poll_alerts",
            params=params,
            investigation_id=investigation_id,
        )
        bundles: list[WazuhNormalizedBundle] = []
        for raw_alert in _extract_affected_items(payload):
            raw_rule = raw_alert.get("rule")
            rule: Mapping[str, Any] = raw_rule if isinstance(raw_rule, Mapping) else {}
            try:
                level = int(rule.get("level", 0))
            except (TypeError, ValueError):
                level = 0
            if level < min_level:
                continue
            bundle = await self.ingest_alert(
                raw_alert,
                investigation_id=investigation_id,
                sync_graph=sync_graph,
                publish_event=publish_events,
            )
            bundles.append(bundle)
        return bundles

    async def get_host_vulnerabilities(
        self,
        agent_id: str,
        *,
        limit: int = 100,
        device_asset_id: str | None = None,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
    ) -> list[WazuhVulnerabilityRecord]:
        """Query host vulnerabilities for `agent_id`, archive raw evidence, and sync KG."""
        clean_id = _validate_agent_id(agent_id)
        payload, digest = await self._authed_get_json(
            f"/vulnerability/{clean_id}",
            operation="get_host_vulnerabilities",
            params={"limit": max(1, min(limit, 1000))},
            investigation_id=investigation_id,
        )
        records = [parse_vulnerability_record(it) for it in _extract_affected_items(payload)]

        if sync_graph and self._kg is not None and records:
            asset_key = device_asset_id or clean_id
            dev_node = DeviceNode(
                asset_id=asset_key,
                hostname=asset_key,
                environment=self._environment,
            ).to_graph_node()
            await self._kg.upsert_node(dev_node)
            now = datetime.now(UTC)
            for rec in records:
                vuln_node = VulnerabilityNode(
                    cve_id=rec.cve,
                    cvss_score=rec.cvss_score,
                ).to_graph_node()
                await self._kg.upsert_node(vuln_node)
                await self._kg.upsert_edge(
                    GraphEdge(
                        edge_type=EdgeType.AFFECTED_BY,
                        source_id=dev_node.node_id,
                        source_label=NodeLabel.DEVICE,
                        target_id=vuln_node.node_id,
                        target_label=NodeLabel.VULNERABILITY,
                        first_seen=now,
                        last_seen=now,
                        confidence=0.90,
                        evidence_ref=digest,
                        investigation_id=investigation_id,
                    )
                )

        return records

    async def get_host_packages(
        self,
        agent_id: str,
        *,
        limit: int = 500,
        investigation_id: UUID | None = None,
    ) -> list[WazuhPackageRecord]:
        """Query installed software packages for `agent_id` via Syscollector."""
        clean_id = _validate_agent_id(agent_id)
        payload, _digest = await self._authed_get_json(
            f"/syscollector/{clean_id}/packages",
            operation="get_host_packages",
            params={"limit": max(1, min(limit, 1000))},
            investigation_id=investigation_id,
        )
        return [parse_package_record(it) for it in _extract_affected_items(payload)]

    async def get_process_list(
        self,
        agent_id: str,
        *,
        limit: int = 500,
        device_asset_id: str | None = None,
        investigation_id: UUID | None = None,
        sync_graph: bool = False,
    ) -> list[WazuhProcessRecord]:
        """Query active processes on `agent_id` via Syscollector and optionally sync KG."""
        clean_id = _validate_agent_id(agent_id)
        payload, digest = await self._authed_get_json(
            f"/syscollector/{clean_id}/processes",
            operation="get_process_list",
            params={"limit": max(1, min(limit, 1000))},
            investigation_id=investigation_id,
        )
        records = [parse_process_record(it) for it in _extract_affected_items(payload)]

        if sync_graph and self._kg is not None and records:
            asset_key = device_asset_id or clean_id
            dev_node = DeviceNode(
                asset_id=asset_key,
                hostname=asset_key,
                environment=self._environment,
            ).to_graph_node()
            await self._kg.upsert_node(dev_node)
            now = datetime.now(UTC)
            for rec in records:
                start_ts = rec.start_time if rec.start_time is not None else int(now.timestamp())
                proc_node = ProcessNode(
                    process_key=f"{asset_key}:{rec.pid}:{start_ts}",
                    device_id=asset_key,
                    pid=rec.pid,
                    name=rec.name,
                    cmdline=rec.cmdline,
                    parent_pid=rec.ppid,
                ).to_graph_node()
                await self._kg.upsert_node(proc_node)
                await self._kg.upsert_edge(
                    GraphEdge(
                        edge_type=EdgeType.RUNS,
                        source_id=dev_node.node_id,
                        source_label=NodeLabel.DEVICE,
                        target_id=proc_node.node_id,
                        target_label=NodeLabel.PROCESS,
                        first_seen=now,
                        last_seen=now,
                        confidence=0.90,
                        evidence_ref=digest,
                        investigation_id=investigation_id,
                    )
                )

        return records

    async def get_fim_events(
        self,
        agent_id: str,
        *,
        limit: int = 200,
        investigation_id: UUID | None = None,
    ) -> list[WazuhFimEvent]:
        """Query File Integrity Monitoring (syscheck) events for `agent_id`."""
        clean_id = _validate_agent_id(agent_id)
        payload, _digest = await self._authed_get_json(
            f"/syscheck/{clean_id}",
            operation="get_fim_events",
            params={"limit": max(1, min(limit, 1000))},
            investigation_id=investigation_id,
        )
        return [parse_fim_event(it) for it in _extract_affected_items(payload)]
