"""Zeek network metadata connector and behavioral analytics (beaconing, exfil, DNS, lateral)."""

from __future__ import annotations

import ipaddress
import json
import math
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from typing import Any
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field

from core.configuration.telemetry import TelemetryRuntime
from core.schemas.actions import ActionEnvironment
from core.storage.asset_inventory import AssetInventory
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import BaseIntegrationConnector, ConnectorConfig
from integrations.suricata.normalizer import is_internal_ip, resolve_device_node_for_ip
from integrations.zeek.normalizer import (
    ZeekConnRecord,
    ZeekDnsRecord,
    ZeekHttpRecord,
    ZeekLogType,
    ZeekNormalizedBundle,
    ZeekSslRecord,
    normalize_zeek_record,
    parse_conn_record,
    parse_dns_record,
    parse_http_record,
    parse_ssl_record,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService
from security.secrets.vault_adapter import SecretsProvider

_LATERAL_ADMIN_PORTS: frozenset[int] = frozenset({22, 135, 139, 445, 3389, 5985, 5986})


class ZeekFlowSummary(BaseModel):
    """Aggregated flow statistics for a `(src_ip, dst_ip, dst_port, proto)` tuple."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    connection_count: int = Field(ge=1)
    total_orig_bytes: int = Field(ge=0)
    total_resp_bytes: int = Field(ge=0)
    avg_duration: float = Field(ge=0.0)
    services: tuple[str, ...] = ()
    first_seen: datetime
    last_seen: datetime


class BeaconingCandidate(BaseModel):
    """Periodic outbound C2 beaconing assessment from Zeek `conn.log` inter-arrival times."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str
    dst_ip: str
    dst_port: int
    connection_count: int = Field(ge=2)
    mean_interval_seconds: float = Field(ge=0.0)
    std_dev_seconds: float = Field(ge=0.0)
    jitter_ratio: float = Field(ge=0.0)
    periodicity_score: float = Field(ge=0.0, le=1.0)
    is_beaconing: bool
    first_seen: datetime
    last_seen: datetime


class ExfiltrationCandidate(BaseModel):
    """Outbound data exfiltration heuristic based on upload volume and byte-ratio asymmetry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_ip: str
    dst_ip: str
    connection_count: int = Field(ge=1)
    total_orig_bytes: int = Field(ge=0)
    total_resp_bytes: int = Field(ge=0)
    upload_ratio: float = Field(ge=0.0, le=1.0)
    producer_consumer_ratio: float = Field(ge=-1.0, le=1.0)
    is_suspicious_exfil: bool


class DnsResolutionChain(BaseModel):
    """DNS resolution chain tracing CNAME hops, resolved IPs, and querying internal hosts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    query: str
    cname_chain: tuple[str, ...] = ()
    resolved_ips: tuple[str, ...] = ()
    queried_by_hosts: tuple[str, ...] = ()
    query_count: int = Field(ge=1)
    nxdomain_count: int = Field(ge=0)
    avg_ttl: float = Field(ge=0.0)
    first_seen: datetime
    last_seen: datetime


class LateralConnectionEdge(BaseModel):
    """Directed internal-to-internal network connection edge extracted from Zeek `conn.log`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    src_host: str
    src_ip: str
    dst_host: str
    dst_ip: str
    dst_ports: tuple[int, ...] = ()
    services: tuple[str, ...] = ()
    uses_admin_port: bool = False
    connection_count: int = Field(ge=1)
    total_bytes: int = Field(ge=0)
    first_seen: datetime
    last_seen: datetime


class LateralConnectionGraph(BaseModel):
    """Internal lateral movement connectivity summary across Zeek flows."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    internal_hosts: tuple[str, ...] = ()
    edges: tuple[LateralConnectionEdge, ...] = ()
    pivot_candidates: tuple[str, ...] = ()


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


class ZeekConnector(BaseIntegrationConnector):
    """Read-only Zeek metadata connector supporting ingestion, KG sync, and behavioral queries."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        asset_inventory: AssetInventory | None = None,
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
        self._environment: ActionEnvironment = environment

        self._conn_logs: list[ZeekConnRecord] = []
        self._dns_logs: list[ZeekDnsRecord] = []
        self._http_logs: list[ZeekHttpRecord] = []
        self._ssl_logs: list[ZeekSslRecord] = []

    @property
    def conn_logs(self) -> tuple[ZeekConnRecord, ...]:
        """Return ingested `conn.log` records."""
        return tuple(self._conn_logs)

    @property
    def dns_logs(self) -> tuple[ZeekDnsRecord, ...]:
        """Return ingested `dns.log` records."""
        return tuple(self._dns_logs)

    @property
    def http_logs(self) -> tuple[ZeekHttpRecord, ...]:
        """Return ingested `http.log` records."""
        return tuple(self._http_logs)

    @property
    def ssl_logs(self) -> tuple[ZeekSslRecord, ...]:
        """Return ingested `ssl.log` records."""
        return tuple(self._ssl_logs)

    async def _sync_bundle_to_graph(self, bundle: ZeekNormalizedBundle) -> None:
        if self._kg is None:
            return
        for node in bundle.nodes:
            await self._kg.upsert_node(node)
        for edge in bundle.edges:
            await self._kg.upsert_edge(edge)

    async def ingest_logs(
        self,
        log_type: ZeekLogType,
        records: Iterable[Mapping[str, Any]],
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
    ) -> list[ZeekNormalizedBundle]:
        """Archive, parse, store, and normalize Zeek log records into Knowledge Graph entities."""
        self.enforce_capability(mode="read", operation=f"ingest_{log_type}_logs")
        bundles: list[ZeekNormalizedBundle] = []

        for raw in records:
            digest, _rec = self.archive_evidence(
                raw,
                operation=f"ingest_{log_type}",
                investigation_id=investigation_id,
                metadata={"zeek_log_type": log_type},
            )
            if log_type == "conn":
                self._conn_logs.append(parse_conn_record(raw, raw_payload_hash=digest))
            elif log_type == "dns":
                self._dns_logs.append(parse_dns_record(raw, raw_payload_hash=digest))
            elif log_type == "http":
                self._http_logs.append(parse_http_record(raw, raw_payload_hash=digest))
            else:
                self._ssl_logs.append(parse_ssl_record(raw, raw_payload_hash=digest))

            bundle = normalize_zeek_record(
                log_type,
                raw,
                raw_payload_hash=digest,
                asset_inventory=self._asset_inventory,
                environment=self._environment,
                investigation_id=investigation_id,
            )
            if sync_graph:
                await self._sync_bundle_to_graph(bundle)
            bundles.append(bundle)

        return bundles

    async def ingest_jsonl(
        self,
        log_type: ZeekLogType,
        lines: str | Iterable[str],
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
    ) -> list[ZeekNormalizedBundle]:
        """Parse newline-delimited Zeek JSON logs and ingest them."""
        raw_lines = lines.splitlines() if isinstance(lines, str) else lines
        parsed_records: list[Mapping[str, Any]] = []
        for raw_line in raw_lines:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, Mapping):
                parsed_records.append(obj)
        return await self.ingest_logs(
            log_type,
            parsed_records,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
        )

    async def fetch_logs(
        self,
        log_type: ZeekLogType,
        *,
        path: str | None = None,
        params: Mapping[str, Any] | None = None,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
    ) -> list[ZeekNormalizedBundle]:
        """Fetch Zeek logs from a remote telemetry API via BaseIntegrationConnector."""
        target_path = path or f"/zeek/{log_type}"
        response, _digest, _rec = await self.request(
            "GET",
            target_path,
            operation=f"fetch_{log_type}_logs",
            mode="read",
            params=params,
            investigation_id=investigation_id,
        )
        body = response.json()
        raw_records: list[Mapping[str, Any]] = []
        if isinstance(body, list):
            raw_records = [r for r in body if isinstance(r, Mapping)]
        elif isinstance(body, Mapping):
            items = body.get("records") or body.get("hits") or []
            if isinstance(items, list):
                raw_records = [r for r in items if isinstance(r, Mapping)]
        return await self.ingest_logs(
            log_type,
            raw_records,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
        )

    # ------------------------------------------------------------------
    # Behavioral Network Telemetry Queries
    # ------------------------------------------------------------------

    def query_flow_summaries(
        self,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[ZeekFlowSummary]:
        """Aggregate `conn.log` flows by `(src_ip, dst_ip, dst_port, proto)`."""
        self.enforce_capability(mode="read", operation="query_flow_summaries")
        grouped: dict[tuple[str, str, int, str], list[ZeekConnRecord]] = {}
        for rec in self._conn_logs:
            if src_ip is not None and rec.orig_h != src_ip:
                continue
            if dst_ip is not None and rec.resp_h != dst_ip:
                continue
            if since is not None and rec.ts < since:
                continue
            if until is not None and rec.ts > until:
                continue
            key = (rec.orig_h, rec.resp_h, rec.resp_p, rec.proto)
            grouped.setdefault(key, []).append(rec)

        summaries: list[ZeekFlowSummary] = []
        for (orig_h, resp_h, resp_p, proto), recs in sorted(grouped.items()):
            total_orig = sum(r.orig_bytes for r in recs)
            total_resp = sum(r.resp_bytes for r in recs)
            avg_dur = sum(r.duration for r in recs) / len(recs)
            services = tuple(sorted({r.service for r in recs if r.service}))
            summaries.append(
                ZeekFlowSummary(
                    src_ip=orig_h,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    proto=proto,
                    connection_count=len(recs),
                    total_orig_bytes=total_orig,
                    total_resp_bytes=total_resp,
                    avg_duration=round(avg_dur, 4),
                    services=services,
                    first_seen=min(r.ts for r in recs),
                    last_seen=max(r.ts for r in recs),
                )
            )
        summaries.sort(
            key=lambda s: (-s.connection_count, -(s.total_orig_bytes + s.total_resp_bytes))
        )
        return summaries

    def detect_beaconing(
        self,
        *,
        min_connections: int = 4,
        max_jitter_ratio: float = 0.20,
        min_interval_seconds: float = 1.0,
        max_interval_seconds: float = 3600.0,
        external_only: bool = True,
    ) -> list[BeaconingCandidate]:
        """Detect periodic C2 beaconing via inter-arrival interval mean & jitter statistics."""
        self.enforce_capability(mode="read", operation="detect_beaconing")
        grouped: dict[tuple[str, str, int], list[datetime]] = {}
        for rec in self._conn_logs:
            if external_only and is_internal_ip(rec.resp_h):
                continue
            grouped.setdefault((rec.orig_h, rec.resp_h, rec.resp_p), []).append(rec.ts)

        candidates: list[BeaconingCandidate] = []
        for (orig_h, resp_h, resp_p), timestamps in sorted(grouped.items()):
            if len(timestamps) < max(2, min_connections):
                continue
            ordered = sorted(timestamps)
            intervals = [
                (ordered[i] - ordered[i - 1]).total_seconds()
                for i in range(1, len(ordered))
            ]
            mean_iv = sum(intervals) / len(intervals)
            if mean_iv <= 0.0:
                continue
            variance = sum((iv - mean_iv) ** 2 for iv in intervals) / len(intervals)
            std_dev = math.sqrt(variance)
            jitter = std_dev / mean_iv
            periodicity = max(0.0, min(1.0, 1.0 - jitter))
            is_beacon = (
                min_interval_seconds <= mean_iv <= max_interval_seconds
                and jitter <= max_jitter_ratio
            )
            candidates.append(
                BeaconingCandidate(
                    src_ip=orig_h,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    connection_count=len(ordered),
                    mean_interval_seconds=round(mean_iv, 4),
                    std_dev_seconds=round(std_dev, 4),
                    jitter_ratio=round(jitter, 6),
                    periodicity_score=round(periodicity, 6),
                    is_beaconing=is_beacon,
                    first_seen=ordered[0],
                    last_seen=ordered[-1],
                )
            )
        candidates.sort(
            key=lambda c: (-int(c.is_beaconing), -c.periodicity_score, -c.connection_count)
        )
        return candidates

    def detect_exfiltration(
        self,
        *,
        min_orig_bytes: int = 1_000_000,
        min_upload_ratio: float = 0.80,
        external_only: bool = True,
    ) -> list[ExfiltrationCandidate]:
        """Identify asymmetric high-volume outbound transfers indicative of data exfiltration."""
        self.enforce_capability(mode="read", operation="detect_exfiltration")
        grouped: dict[tuple[str, str], list[ZeekConnRecord]] = {}
        for rec in self._conn_logs:
            if external_only and is_internal_ip(rec.resp_h):
                continue
            grouped.setdefault((rec.orig_h, rec.resp_h), []).append(rec)

        candidates: list[ExfiltrationCandidate] = []
        for (orig_h, resp_h), recs in sorted(grouped.items()):
            total_orig = sum(r.orig_bytes for r in recs)
            total_resp = sum(r.resp_bytes for r in recs)
            total_all = total_orig + total_resp
            if total_all == 0:
                continue
            upload_ratio = total_orig / total_all
            pcr = (total_orig - total_resp) / total_all
            suspicious = total_orig >= min_orig_bytes and upload_ratio >= min_upload_ratio
            candidates.append(
                ExfiltrationCandidate(
                    src_ip=orig_h,
                    dst_ip=resp_h,
                    connection_count=len(recs),
                    total_orig_bytes=total_orig,
                    total_resp_bytes=total_resp,
                    upload_ratio=round(upload_ratio, 6),
                    producer_consumer_ratio=round(pcr, 6),
                    is_suspicious_exfil=suspicious,
                )
            )
        candidates.sort(key=lambda c: (-int(c.is_suspicious_exfil), -c.total_orig_bytes))
        return candidates

    def query_dns_resolution_chains(
        self,
        *,
        domain: str | None = None,
        src_ip: str | None = None,
    ) -> list[DnsResolutionChain]:
        """Trace multi-hop CNAME -> A/AAAA DNS resolution chains across Zeek `dns.log`."""
        self.enforce_capability(mode="read", operation="query_dns_resolution_chains")
        target_dom = domain.strip().lower().rstrip(".") if domain else None

        by_query: dict[str, list[ZeekDnsRecord]] = {}
        for rec in self._dns_logs:
            if not rec.query:
                continue
            if src_ip is not None and rec.orig_h != src_ip:
                continue
            by_query.setdefault(rec.query, []).append(rec)

        # Build direct CNAME -> targets & domain -> IPs maps for chain resolution
        cname_next: dict[str, list[str]] = {}
        direct_ips: dict[str, list[str]] = {}
        for q, recs in by_query.items():
            for rec in recs:
                for ans in rec.answers:
                    cleaned = ans.strip().lower().rstrip(".")
                    if _is_ip_literal(cleaned):
                        norm_ip = str(ipaddress.ip_address(cleaned))
                        if norm_ip not in direct_ips.setdefault(q, []):
                            direct_ips[q].append(norm_ip)
                    else:
                        if cleaned and cleaned != q and cleaned not in cname_next.setdefault(q, []):
                            cname_next[q].append(cleaned)

        chains: list[DnsResolutionChain] = []
        queries_to_build = (
            [target_dom] if target_dom and target_dom in by_query else sorted(by_query)
        )

        for q in queries_to_build:
            recs = by_query[q]
            # BFS over CNAME hops (bounded to prevent cycles)
            visited: set[str] = {q}
            cname_hops: list[str] = []
            resolved_ips: list[str] = list(direct_ips.get(q, []))
            frontier = list(cname_next.get(q, []))
            while frontier and len(visited) < 16:
                hop = frontier.pop(0)
                if hop in visited:
                    continue
                visited.add(hop)
                cname_hops.append(hop)
                for ip_val in direct_ips.get(hop, []):
                    if ip_val not in resolved_ips:
                        resolved_ips.append(ip_val)
                for nxt in cname_next.get(hop, []):
                    if nxt not in visited:
                        frontier.append(nxt)

            all_ttls = [ttl for r in recs for ttl in r.ttls]
            avg_ttl = (sum(all_ttls) / len(all_ttls)) if all_ttls else 0.0
            chains.append(
                DnsResolutionChain(
                    query=q,
                    cname_chain=tuple(cname_hops),
                    resolved_ips=tuple(resolved_ips),
                    queried_by_hosts=tuple(sorted({r.orig_h for r in recs})),
                    query_count=len(recs),
                    nxdomain_count=sum(1 for r in recs if r.rcode_name == "NXDOMAIN"),
                    avg_ttl=round(avg_ttl, 2),
                    first_seen=min(r.ts for r in recs),
                    last_seen=max(r.ts for r in recs),
                )
            )

        return chains

    def build_lateral_connection_graph(
        self,
        *,
        admin_ports_only: bool = False,
    ) -> LateralConnectionGraph:
        """Build an internal-to-internal lateral movement graph and highlight pivot hosts."""
        self.enforce_capability(mode="read", operation="build_lateral_connection_graph")
        grouped: dict[tuple[str, str], list[ZeekConnRecord]] = {}
        for rec in self._conn_logs:
            if rec.orig_h == rec.resp_h:
                continue
            if not (is_internal_ip(rec.orig_h) and is_internal_ip(rec.resp_h)):
                continue
            if admin_ports_only and rec.resp_p not in _LATERAL_ADMIN_PORTS:
                continue
            grouped.setdefault((rec.orig_h, rec.resp_h), []).append(rec)

        hosts: set[str] = set()
        edges: list[LateralConnectionEdge] = []
        fanout: dict[str, set[str]] = {}
        admin_touchers: set[str] = set()

        for (src_ip, dst_ip), recs in sorted(grouped.items()):
            src_dev, _ = resolve_device_node_for_ip(
                src_ip, asset_inventory=self._asset_inventory, environment=self._environment
            )
            dst_dev, _ = resolve_device_node_for_ip(
                dst_ip, asset_inventory=self._asset_inventory, environment=self._environment
            )
            hosts.add(src_dev.asset_id)
            hosts.add(dst_dev.asset_id)
            ports = tuple(sorted({r.resp_p for r in recs if r.resp_p > 0}))
            uses_admin = any(p in _LATERAL_ADMIN_PORTS for p in ports)
            if uses_admin:
                admin_touchers.add(src_dev.asset_id)
            fanout.setdefault(src_dev.asset_id, set()).add(dst_dev.asset_id)
            edges.append(
                LateralConnectionEdge(
                    src_host=src_dev.asset_id,
                    src_ip=src_ip,
                    dst_host=dst_dev.asset_id,
                    dst_ip=dst_ip,
                    dst_ports=ports,
                    services=tuple(sorted({r.service for r in recs if r.service})),
                    uses_admin_port=uses_admin,
                    connection_count=len(recs),
                    total_bytes=sum(r.orig_bytes + r.resp_bytes for r in recs),
                    first_seen=min(r.ts for r in recs),
                    last_seen=max(r.ts for r in recs),
                )
            )

        pivots = sorted(
            {
                host
                for host, targets in fanout.items()
                if len(targets) >= 2 or host in admin_touchers
            }
        )
        return LateralConnectionGraph(
            internal_hosts=tuple(sorted(hosts)),
            edges=tuple(edges),
            pivot_candidates=tuple(pivots),
        )
