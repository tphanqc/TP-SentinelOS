"""Governed multi-format RAG document ingestor and retrieval-time sanitization pipeline.

Supports ingesting:
1. Markdown runbooks (`ingest_markdown_runbook`)
2. JSON network topologies (`ingest_network_topology`)
3. CVE bulletins (`ingest_cve_bulletin`)
4. Historical incident reports (`ingest_incident_report`)

Every chunk passes through `RAGSanitizer` at BOTH ingest time (quarantining poisoned
chunks and auditing `POLICY_VIOLATION_ATTEMPT`) and retrieval time (`retrieve_safe()`),
wrapping all outputs in `<retrieved_evidence>` data-only delimiters.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.evidence import DataClassification, compute_sha256
from intelligence.memory.long_term import SourceTrustTier
from intelligence.rag.retriever import HybridRetriever, RetrievalScope
from intelligence.rag.sanitizer import RAGSanitizer, SanitizedRetrievedChunk
from intelligence.rag.store import RAGChunk, chunk_document, make_chunk_id
from security.audit.ledger import AuditEventType, AuditLedger

DocumentFormat = Literal["markdown_runbook", "network_topology", "cve_bulletin", "incident_report"]


class IngestionReport(BaseModel):
    """Auditable summary of ingesting and sanitizing a single security document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str
    doc_format: DocumentFormat
    source_trust_tier: SourceTrustTier
    total_chunks: int = Field(ge=0)
    active_chunks: int = Field(ge=0)
    quarantined_chunks: int = Field(ge=0)
    chunk_ids: tuple[str, ...] = ()
    quarantined_chunk_ids: tuple[str, ...] = ()


def render_network_topology_markdown(topology: Mapping[str, Any] | str) -> str:
    """Convert a JSON network topology specification into section-anchored Markdown."""
    data = json.loads(topology) if isinstance(topology, str) else dict(topology)
    if not isinstance(data, Mapping):
        msg = "Network topology payload must be a JSON object"
        raise ValueError(msg)

    lines: list[str] = []
    name = str(data.get("name", "Network Topology"))
    lines.append(f"# {name}")
    if data.get("description"):
        lines.append(str(data["description"]))

    zones = data.get("zones", [])
    if isinstance(zones, list) and zones:
        lines.append("\n## Network Zones")
        for zone in zones:
            if not isinstance(zone, Mapping):
                continue
            z_name = zone.get("name", zone.get("id", "unknown-zone"))
            cidr = zone.get("cidr", "unknown")
            env = zone.get("environment", "unknown")
            exposure = zone.get("exposure", "internal")
            lines.append(f"- Zone {z_name}: CIDR {cidr}, environment={env}, exposure={exposure}")

    firewalls = data.get("firewalls", [])
    if isinstance(firewalls, list) and firewalls:
        lines.append("\n## Firewall Controls")
        for fw in firewalls:
            if not isinstance(fw, Mapping):
                continue
            fw_id = fw.get("id", fw.get("name", "fw"))
            protects = ", ".join(str(x) for x in fw.get("protects", []))
            mgmt_ip = fw.get("ip", "unknown")
            lines.append(f"- Firewall {fw_id} (IP {mgmt_ip}) protects: {protects or 'unspecified'}")

    assets = data.get("assets", [])
    if isinstance(assets, list) and assets:
        lines.append("\n## Topology Assets")
        for asset in assets:
            if not isinstance(asset, Mapping):
                continue
            a_id = asset.get("asset_id", asset.get("id", "asset"))
            ip = asset.get("ip", "unknown")
            role = asset.get("role", asset.get("kind", "host"))
            crit = asset.get("criticality", "unspecified")
            deps = ", ".join(str(d) for d in asset.get("depends_on", []))
            lines.append(
                f"- Asset {a_id} (IP {ip}, role={role}, criticality={crit})"
                + (f" depends on {deps}" if deps else "")
            )

    return "\n".join(lines).strip()


def render_cve_bulletin_markdown(bulletin: Mapping[str, Any] | str) -> str:
    """Convert a structured JSON CVE bulletin (or Markdown string) into indexed sections."""
    if isinstance(bulletin, str):
        stripped = bulletin.lstrip()
        if not stripped.startswith("{"):
            return bulletin
        data = json.loads(bulletin)
    else:
        data = dict(bulletin)

    if not isinstance(data, Mapping):
        msg = "CVE bulletin JSON must be an object"
        raise ValueError(msg)

    cve_id = str(data.get("cve_id", "CVE-UNKNOWN"))
    cvss = data.get("cvss_score", "unknown")
    kev = data.get("kev_listed", False)
    summary = str(data.get("summary", ""))
    affected = ", ".join(str(p) for p in data.get("affected_products", []))
    mitigation = str(data.get("mitigation", ""))
    references = ", ".join(str(r) for r in data.get("references", []))

    sections = [
        f"# {cve_id}",
        f"CVSS Score: {cvss} | CISA KEV Listed: {kev}",
        f"Affected Products: {affected or 'unspecified'}",
        f"\n## Vulnerability Summary\n{summary}",
    ]
    if mitigation:
        sections.append(f"\n## Mitigation & Remediation\n{mitigation}")
    if references:
        sections.append(f"\n## References\n{references}")
    return "\n".join(sections).strip()


def render_incident_report_markdown(report: Mapping[str, Any] | str) -> str:
    """Convert a historical incident report (JSON object or Markdown) into indexed sections."""
    if isinstance(report, str):
        stripped = report.lstrip()
        if not stripped.startswith("{"):
            return report
        data = json.loads(report)
    else:
        data = dict(report)

    if not isinstance(data, Mapping):
        msg = "Incident report JSON must be an object"
        raise ValueError(msg)

    inc_id = str(data.get("incident_id", "INC-UNKNOWN"))
    title = str(data.get("title", "Security Incident"))
    severity = str(data.get("severity", "medium"))
    root_cause = str(data.get("root_cause", ""))
    iocs = ", ".join(str(i) for i in data.get("iocs", []))
    remediation = str(data.get("remediation", ""))
    lessons = str(data.get("lessons_learned", ""))
    timeline = data.get("timeline", [])

    parts = [
        f"# Incident {inc_id}: {title}",
        f"Severity: {severity}",
        f"Indicators of Compromise (IOCs): {iocs or 'none'}",
    ]
    if root_cause:
        parts.append(f"\n## Root Cause\n{root_cause}")
    if isinstance(timeline, list) and timeline:
        tl_lines = "\n".join(f"- {entry}" for entry in timeline)
        parts.append(f"\n## Incident Timeline\n{tl_lines}")
    if remediation:
        parts.append(f"\n## Verified Remediation\n{remediation}")
    if lessons:
        parts.append(f"\n## Lessons Learned\n{lessons}")
    return "\n".join(parts).strip()


class RAGIngestor:
    """Multi-format security document ingestor and governed prompt-safe RAG retriever."""

    def __init__(
        self,
        *,
        retriever: HybridRetriever,
        sanitizer: RAGSanitizer | None = None,
        audit_ledger: AuditLedger | None = None,
    ) -> None:
        self._retriever = retriever
        self._sanitizer = sanitizer or RAGSanitizer()
        self._audit_ledger = audit_ledger

    @property
    def retriever(self) -> HybridRetriever:
        return self._retriever

    @property
    def sanitizer(self) -> RAGSanitizer:
        return self._sanitizer

    async def _ingest_rendered_markdown(
        self,
        *,
        doc_id: str,
        doc_format: DocumentFormat,
        markdown_text: str,
        tenant_id: str,
        classification: DataClassification,
        source_trust_tier: SourceTrustTier,
        tags: Iterable[str],
        metadata: Mapping[str, Any] | None,
        max_chunk_chars: int,
        overlap_chars: int,
        trace_id: str,
        ingested_at: datetime | None,
    ) -> IngestionReport:
        raw_sections = chunk_document(
            doc_id,
            markdown_text,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
        )
        if not raw_sections:
            return IngestionReport(
                doc_id=doc_id,
                doc_format=doc_format,
                source_trust_tier=source_trust_tier,
                total_chunks=0,
                active_chunks=0,
                quarantined_chunks=0,
            )

        ts = ingested_at or datetime.now(UTC)
        norm_tags = tuple(sorted({doc_format, *(t.strip().lower() for t in tags if t.strip())}))

        scanned_items = [
            (
                sec,
                self._sanitizer.scan_for_ingest(
                    sec.content,
                    source_trust_tier=source_trust_tier,
                ),
            )
            for sec in raw_sections
        ]

        embed_inputs = [
            f"{sec.section}\n{scan.sanitized_text}" for sec, scan in scanned_items
        ]
        vectors = await self._retriever.embedder.embed_batch(embed_inputs)

        chunks_to_store: list[RAGChunk] = []
        quarantined_ids: list[str] = []
        any_chunk_poisoned = any(scan.should_quarantine for _, scan in scanned_items)
        quarantine_entire_doc = any_chunk_poisoned and source_trust_tier == "external_ti"

        for (sec, scan), vec in zip(scanned_items, vectors, strict=True):
            final_text = scan.sanitized_text.strip() or "[NEUTRALIZED_EMPTY_CHUNK]"
            final_hash = compute_sha256(final_text.encode("utf-8"))
            chunk_id = make_chunk_id(sec.doc_id, sec.chunk_index, final_hash)
            is_quarantined = scan.should_quarantine or quarantine_entire_doc

            chunk_meta = {
                **dict(metadata or {}),
                "doc_format": doc_format,
                "untrusted_external": scan.untrusted_external,
                "injection_detected": scan.injection_detected,
                "injection_score": scan.injection_score,
                "injection_risk_level": scan.risk_level,
                "hidden_chars_stripped": scan.hidden_chars_stripped,
                "raw_content_sha256": sec.content_sha256,
                "document_quarantined": quarantine_entire_doc,
            }

            if is_quarantined:
                quarantined_ids.append(chunk_id)
                if scan.should_quarantine and self._audit_ledger is not None:
                    await self._audit_ledger.append(
                        event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                        actor="intelligence:rag_ingestor",
                        trace_id=trace_id,
                        decision="quarantine",
                        details={
                            "action": "rag.ingest_quarantine",
                            "doc_id": doc_id,
                            "chunk_id": chunk_id,
                            "section": sec.section,
                            "source_trust_tier": source_trust_tier,
                            "injection_score": scan.injection_score,
                            "categories": sorted({f.category for f in scan.findings}),
                        },
                        created_at=ts,
                    )

            chunks_to_store.append(
                RAGChunk(
                    chunk_id=chunk_id,
                    doc_id=sec.doc_id,
                    section=sec.section,
                    chunk_index=sec.chunk_index,
                    content=final_text,
                    content_sha256=final_hash,
                    embedding=vec,
                    embedding_model=self._retriever.embedder.model_id,
                    tenant_id=tenant_id,
                    classification=classification,
                    source_trust_tier=source_trust_tier,
                    tags=norm_tags,
                    quarantined=is_quarantined,
                    metadata=chunk_meta,
                    ingested_at=ts,
                )
            )

        await self._retriever.store.upsert_chunks(chunks_to_store)
        return IngestionReport(
            doc_id=doc_id,
            doc_format=doc_format,
            source_trust_tier=source_trust_tier,
            total_chunks=len(chunks_to_store),
            active_chunks=len(chunks_to_store) - len(quarantined_ids),
            quarantined_chunks=len(quarantined_ids),
            chunk_ids=tuple(c.chunk_id for c in chunks_to_store),
            quarantined_chunk_ids=tuple(quarantined_ids),
        )

    async def ingest_markdown_runbook(
        self,
        *,
        doc_id: str,
        markdown: str,
        tenant_id: str = "default",
        classification: DataClassification = "internal",
        source_trust_tier: SourceTrustTier = "internal_runbook",
        tags: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
        max_chunk_chars: int = 800,
        overlap_chars: int = 100,
        trace_id: str = "unknown",
        ingested_at: datetime | None = None,
    ) -> IngestionReport:
        """Ingest and sanitize a Markdown incident response runbook or policy document."""
        return await self._ingest_rendered_markdown(
            doc_id=doc_id,
            doc_format="markdown_runbook",
            markdown_text=markdown,
            tenant_id=tenant_id,
            classification=classification,
            source_trust_tier=source_trust_tier,
            tags=tags,
            metadata=metadata,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
            trace_id=trace_id,
            ingested_at=ingested_at,
        )

    async def ingest_network_topology(
        self,
        *,
        doc_id: str,
        topology: Mapping[str, Any] | str,
        tenant_id: str = "default",
        classification: DataClassification = "internal",
        source_trust_tier: SourceTrustTier = "internal_policy",
        tags: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
        max_chunk_chars: int = 800,
        overlap_chars: int = 100,
        trace_id: str = "unknown",
        ingested_at: datetime | None = None,
    ) -> IngestionReport:
        """Ingest a JSON network topology into searchable section-anchored chunks."""
        rendered = render_network_topology_markdown(topology)
        return await self._ingest_rendered_markdown(
            doc_id=doc_id,
            doc_format="network_topology",
            markdown_text=rendered,
            tenant_id=tenant_id,
            classification=classification,
            source_trust_tier=source_trust_tier,
            tags=tags,
            metadata=metadata,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
            trace_id=trace_id,
            ingested_at=ingested_at,
        )

    async def ingest_cve_bulletin(
        self,
        *,
        doc_id: str,
        bulletin: Mapping[str, Any] | str,
        tenant_id: str = "default",
        classification: DataClassification = "public",
        source_trust_tier: SourceTrustTier = "external_ti",
        tags: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
        max_chunk_chars: int = 800,
        overlap_chars: int = 100,
        trace_id: str = "unknown",
        ingested_at: datetime | None = None,
    ) -> IngestionReport:
        """Ingest an external or internal CVE bulletin (JSON or Markdown) with TI sanitization."""
        rendered = render_cve_bulletin_markdown(bulletin)
        return await self._ingest_rendered_markdown(
            doc_id=doc_id,
            doc_format="cve_bulletin",
            markdown_text=rendered,
            tenant_id=tenant_id,
            classification=classification,
            source_trust_tier=source_trust_tier,
            tags=tags,
            metadata=metadata,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
            trace_id=trace_id,
            ingested_at=ingested_at,
        )

    async def ingest_incident_report(
        self,
        *,
        doc_id: str,
        report: Mapping[str, Any] | str,
        tenant_id: str = "default",
        classification: DataClassification = "internal",
        source_trust_tier: SourceTrustTier = "internal_runbook",
        tags: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
        max_chunk_chars: int = 800,
        overlap_chars: int = 100,
        trace_id: str = "unknown",
        ingested_at: datetime | None = None,
    ) -> IngestionReport:
        """Ingest a historical incident report (JSON or Markdown) with provenance & sanitization."""
        rendered = render_incident_report_markdown(report)
        return await self._ingest_rendered_markdown(
            doc_id=doc_id,
            doc_format="incident_report",
            markdown_text=rendered,
            tenant_id=tenant_id,
            classification=classification,
            source_trust_tier=source_trust_tier,
            tags=tags,
            metadata=metadata,
            max_chunk_chars=max_chunk_chars,
            overlap_chars=overlap_chars,
            trace_id=trace_id,
            ingested_at=ingested_at,
        )

    async def retrieve_safe(
        self,
        query: str,
        *,
        scope: RetrievalScope | None = None,
        top_k: int = 5,
        drop_high_risk_on_retrieve: bool = True,
        trace_id: str = "unknown",
    ) -> list[SanitizedRetrievedChunk]:
        """Retrieve chunks with mandatory retrieval-time re-sanitization and data framing."""
        active_scope = scope or RetrievalScope()
        raw_hits = await self._retriever.retrieve(query, scope=active_scope, top_k=top_k)

        safe_results: list[SanitizedRetrievedChunk] = []
        for hit in raw_hits:
            sanitized = self._sanitizer.sanitize_retrieved_chunk(hit)
            if sanitized.injection_flagged and self._audit_ledger is not None:
                await self._audit_ledger.append(
                    event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
                    actor="intelligence:rag_retriever",
                    trace_id=trace_id,
                    decision="drop" if drop_high_risk_on_retrieve else "neutralized",
                    details={
                        "action": "rag.retrieve_injection_detected",
                        "doc_id": hit.citation.doc_id,
                        "chunk_id": hit.chunk.chunk_id,
                        "risk_level": sanitized.risk_level,
                        "categories": sorted({f.category for f in sanitized.findings}),
                    },
                )
            if drop_high_risk_on_retrieve and sanitized.risk_level in {"high", "critical"}:
                continue
            safe_results.append(sanitized)

        return safe_results
