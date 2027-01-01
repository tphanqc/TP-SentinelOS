"""OpenCTI STIX2 response mapper with RAGSanitizer defense and Knowledge Graph extraction."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.events import EventSeverity
from core.schemas.evidence import compute_sha256, validate_sha256_digest
from integrations.suricata.normalizer import is_internal_ip
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    DomainNode,
    EdgeType,
    GraphEdge,
    GraphNode,
    IPAddressNode,
    NodeLabel,
    ThreatCampaignNode,
    VulnerabilityNode,
)
from intelligence.rag.sanitizer import RAGSanitizer

OpenCTIIndicatorType = Literal["ip", "domain", "sha256", "cve"]
ThreatVerdict = Literal["malicious", "suspicious", "benign", "unknown"]

_MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$")


class ThreatCampaignSummary(BaseModel):
    """Normalized OpenCTI Threat Actor / Intrusion Set / Campaign enrichment record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    campaign_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    actor: str = ""
    description_sanitized: str = ""
    mitre_techniques: tuple[str, ...] = ()
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    injection_flagged: bool = False


class CveExploitabilityContext(BaseModel):
    """Normalized OpenCTI CVE vulnerability and exploitability context."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cve_id: str
    cvss_score: float = Field(ge=0.0, le=10.0)
    severity: EventSeverity = "medium"
    kev_listed: bool = False
    exploit_available: bool = False
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    description_sanitized: str = ""
    injection_flagged: bool = False
    references: tuple[str, ...] = ()


class OpenCTIEnrichmentResult(BaseModel):
    """Normalized OpenCTI enrichment result with sanitized text, Evidence hash & KG entities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator_type: OpenCTIIndicatorType
    indicator_value: str
    found: bool
    from_cache: bool = False
    from_offline_fixture: bool = False
    stix_id: str | None = None
    entity_type: str = ""
    reputation_score: float = Field(default=0.0, ge=0.0, le=100.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    verdict: ThreatVerdict = "unknown"
    labels: tuple[str, ...] = ()
    threat_actors: tuple[str, ...] = ()
    campaigns: tuple[ThreatCampaignSummary, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    cve_context: CveExploitabilityContext | None = None
    sanitized_description: str = ""
    injection_flagged: bool = False
    injection_categories: tuple[str, ...] = ()
    evidence_digest: str
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


def normalize_indicator_value(indicator_type: OpenCTIIndicatorType, value: str) -> str:
    """Validate and canonicalize an IP, domain, SHA-256 hash, or CVE identifier."""
    cleaned = value.strip()
    if indicator_type == "ip":
        return str(ipaddress.ip_address(cleaned))
    if indicator_type == "domain":
        dom = cleaned.lower().rstrip(".")
        if not _DOMAIN_RE.match(dom):
            msg = f"Invalid domain indicator: {value!r}"
            raise ValueError(msg)
        return dom
    if indicator_type == "sha256":
        match = _SHA256_RE.match(cleaned)
        if not match:
            msg = f"Invalid SHA-256 hash indicator: {value!r}"
            raise ValueError(msg)
        return match.group(1).lower()
    if indicator_type == "cve":
        cve = cleaned.upper()
        if not _CVE_ID_RE.match(cve):
            msg = f"Invalid CVE indicator: {value!r}"
            raise ValueError(msg)
        return cve
    msg = f"Unsupported indicator_type: {indicator_type!r}"
    raise ValueError(msg)


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _extract_edges_nodes(container: Any) -> list[Mapping[str, Any]]:
    """Extract GraphQL Relay `edges[].node` items from an OpenCTI connection object."""
    if isinstance(container, list):
        return [item for item in container if isinstance(item, Mapping)]
    if not isinstance(container, Mapping):
        return []
    edges = container.get("edges")
    if isinstance(edges, list):
        nodes: list[Mapping[str, Any]] = []
        for edge in edges:
            if isinstance(edge, Mapping):
                node = edge.get("node")
                if isinstance(node, Mapping):
                    nodes.append(node)
        return nodes
    return []


def _extract_labels(obj: Mapping[str, Any]) -> tuple[str, ...]:
    raw_labels = _extract_edges_nodes(obj.get("objectLabel"))
    labels: list[str] = []
    for item in raw_labels:
        val = item.get("value")
        if isinstance(val, str) and val.strip():
            norm = val.strip().lower()
            if norm not in labels:
                labels.append(norm)
    return tuple(labels)


def _normalize_confidence(raw: Any, default: float = 0.5) -> float:
    if raw is None:
        return default
    try:
        num = float(raw)
    except (TypeError, ValueError):
        return default
    if num > 1.0:
        num = num / 100.0
    return round(max(0.0, min(1.0, num)), 4)


def _normalize_score(raw: Any, default: float = 0.0) -> float:
    if raw is None:
        return default
    try:
        num = float(raw)
    except (TypeError, ValueError):
        return default
    return round(max(0.0, min(100.0, num)), 2)


def _score_to_verdict(
    score: float, *, has_campaigns: bool, labels: tuple[str, ...]
) -> ThreatVerdict:
    label_set = set(labels)
    if score >= 70.0 or has_campaigns or bool(label_set & {"malicious", "c2", "ransomware", "apt"}):
        return "malicious"
    if score >= 35.0 or bool(label_set & {"suspicious", "scanner", "tor"}):
        return "suspicious"
    if score > 0.0 or "benign" in label_set:
        return "benign"
    return "unknown"


def _cvss_to_severity(cvss: float, raw_severity: Any = None) -> EventSeverity:
    if isinstance(raw_severity, str):
        low = raw_severity.strip().lower()
        if low in {"critical", "high", "medium", "low", "info"}:
            return low  # type: ignore[return-value]
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "info"


def _canonical_digest(raw_response: Mapping[str, Any], evidence_digest: str | None) -> str:
    if evidence_digest is not None:
        return validate_sha256_digest(evidence_digest)
    canonical = json.dumps(raw_response, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return compute_sha256(canonical)


def _sanitize_external_text(
    text: str,
    sanitizer: RAGSanitizer,
) -> tuple[str, bool, tuple[str, ...]]:
    if not text.strip():
        return "", False, ()
    scan = sanitizer.scan_for_ingest(text, source_trust_tier="external_ti")
    cats = tuple(dict.fromkeys(f.category for f in scan.findings))
    return scan.sanitized_text, scan.injection_detected, cats


def map_observable_response(
    indicator_type: Literal["ip", "domain", "sha256"],
    indicator_value: str,
    raw_response: Mapping[str, Any],
    *,
    evidence_digest: str | None = None,
    sanitizer: RAGSanitizer | None = None,
    investigation_id: UUID | None = None,
    from_offline_fixture: bool = False,
) -> OpenCTIEnrichmentResult:
    """Map an OpenCTI GraphQL `stixCyberObservables` response into enrichment + KG entities."""
    norm_val = normalize_indicator_value(indicator_type, indicator_value)
    digest = _canonical_digest(raw_response, evidence_digest)
    rag_sanitizer = sanitizer or RAGSanitizer()

    data_block = _as_mapping(raw_response.get("data"))
    obs_nodes = _extract_edges_nodes(data_block.get("stixCyberObservables"))
    if not obs_nodes:
        return OpenCTIEnrichmentResult(
            indicator_type=indicator_type,
            indicator_value=norm_val,
            found=False,
            from_offline_fixture=from_offline_fixture,
            evidence_digest=digest,
        )

    obs = obs_nodes[0]
    stix_id = str(obs.get("standard_id") or obs.get("id") or "") or None
    entity_type = str(obs.get("entity_type") or "")
    score = _normalize_score(obs.get("x_opencti_score"), default=0.0)
    labels = _extract_labels(obs)

    raw_desc = str(obs.get("x_opencti_description") or obs.get("description") or "")
    sanitized_desc, desc_flagged, desc_cats = _sanitize_external_text(raw_desc, rag_sanitizer)

    injection_flagged = desc_flagged
    all_injection_cats: list[str] = list(desc_cats)
    threat_actors: list[str] = []
    mitre_techniques: list[str] = []
    campaigns: list[ThreatCampaignSummary] = []
    confidences: list[float] = []

    if obs.get("confidence") is not None:
        confidences.append(_normalize_confidence(obs.get("confidence")))

    # Parse related indicators for score/confidence
    for ind in _extract_edges_nodes(obs.get("indicators")):
        ind_score = _normalize_score(ind.get("x_opencti_score"), default=0.0)
        score = max(score, ind_score)
        if ind.get("confidence") is not None:
            confidences.append(_normalize_confidence(ind.get("confidence")))
        ind_desc = str(ind.get("description") or "")
        if ind_desc:
            s_text, s_flag, s_cats = _sanitize_external_text(ind_desc, rag_sanitizer)
            if s_flag:
                injection_flagged = True
                all_injection_cats.extend(s_cats)
            if not sanitized_desc and s_text:
                sanitized_desc = s_text

    # Parse STIX core relationships (Threat-Actor, Intrusion-Set, Campaign, Attack-Pattern)
    rel_nodes = _extract_edges_nodes(obs.get("stixCoreRelationships"))
    for rel in rel_nodes:
        rel_conf = _normalize_confidence(rel.get("confidence"), default=0.75)
        confidences.append(rel_conf)
        target = _as_mapping(rel.get("to") or rel.get("from"))
        if not target:
            continue
        t_type = str(target.get("entity_type") or "").lower()
        t_name = str(target.get("name") or "").strip()
        t_id = str(target.get("standard_id") or target.get("id") or t_name).strip()
        t_desc = str(target.get("description") or "")
        s_desc, s_flag, s_cats = _sanitize_external_text(t_desc, rag_sanitizer)
        if s_flag:
            injection_flagged = True
            all_injection_cats.extend(s_cats)

        if t_type == "attack-pattern":
            raw_mid = str(target.get("x_mitre_id") or "")
            for match in _MITRE_ID_RE.findall(f"{raw_mid} {t_name}".upper()):
                if match not in mitre_techniques:
                    mitre_techniques.append(match)
        elif t_type in {"threat-actor", "threat-actor-group", "threat-actor-individual"}:
            if t_name and t_name not in threat_actors:
                threat_actors.append(t_name)
        elif t_type in {"intrusion-set", "campaign", "malware"} and t_name:
            camp_mitre: list[str] = []
            for ap in _extract_edges_nodes(target.get("attackPatterns")):
                ap_mid = str(ap.get("x_mitre_id") or ap.get("name") or "")
                for match in _MITRE_ID_RE.findall(ap_mid.upper()):
                    if match not in camp_mitre:
                        camp_mitre.append(match)
                    if match not in mitre_techniques:
                        mitre_techniques.append(match)
            actor_name = str(target.get("actor") or (threat_actors[0] if threat_actors else ""))
            campaigns.append(
                ThreatCampaignSummary(
                    campaign_id=t_id,
                    name=t_name,
                    actor=actor_name,
                    description_sanitized=s_desc,
                    mitre_techniques=tuple(camp_mitre),
                    confidence=rel_conf,
                    injection_flagged=s_flag,
                )
            )

    # If Threat Actors exist without explicit Campaign/Intrusion-Set objects, represent as campaign
    if threat_actors and not campaigns:
        for actor in threat_actors:
            campaigns.append(
                ThreatCampaignSummary(
                    campaign_id=f"actor:{actor.lower().replace(' ', '-')}",
                    name=actor,
                    actor=actor,
                    description_sanitized=sanitized_desc,
                    mitre_techniques=tuple(mitre_techniques),
                    confidence=max(confidences) if confidences else 0.75,
                    injection_flagged=injection_flagged,
                )
            )

    overall_conf = max(confidences) if confidences else (0.75 if score >= 50 else 0.5)
    verdict = _score_to_verdict(score, has_campaigns=bool(campaigns), labels=labels)

    # Build Knowledge Graph nodes & edges
    now = datetime.now(UTC)
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []

    obs_graph_node: GraphNode | None = None
    if indicator_type == "ip":
        obs_graph_node = IPAddressNode(
            ip=norm_val,
            is_internal=is_internal_ip(norm_val),
            reputation_score=score,
        ).to_graph_node()
        nodes.append(obs_graph_node)
    elif indicator_type == "domain":
        obs_graph_node = DomainNode(
            fqdn=norm_val,
            first_seen=now,
            reputation_score=score,
        ).to_graph_node()
        nodes.append(obs_graph_node)

    for camp in campaigns:
        camp_node = ThreatCampaignNode(
            campaign_id=camp.campaign_id,
            name=camp.name,
            actor=camp.actor or (threat_actors[0] if threat_actors else ""),
            mitre_techniques=camp.mitre_techniques or tuple(mitre_techniques),
            confidence=camp.confidence,
        ).to_graph_node()
        nodes.append(camp_node)
        if obs_graph_node is not None:
            edges.append(
                GraphEdge(
                    edge_type=EdgeType.ASSOCIATED_WITH,
                    source_id=obs_graph_node.node_id,
                    source_label=obs_graph_node.label,
                    target_id=camp_node.node_id,
                    target_label=NodeLabel.THREAT_CAMPAIGN,
                    first_seen=now,
                    last_seen=now,
                    confidence=camp.confidence,
                    evidence_ref=digest,
                    investigation_id=investigation_id,
                    properties={"source_integration": "opencti"},
                )
            )

    return OpenCTIEnrichmentResult(
        indicator_type=indicator_type,
        indicator_value=norm_val,
        found=True,
        from_offline_fixture=from_offline_fixture,
        stix_id=stix_id,
        entity_type=entity_type,
        reputation_score=score,
        confidence=overall_conf,
        verdict=verdict,
        labels=labels,
        threat_actors=tuple(threat_actors),
        campaigns=tuple(campaigns),
        mitre_techniques=tuple(mitre_techniques),
        sanitized_description=sanitized_desc,
        injection_flagged=injection_flagged,
        injection_categories=tuple(dict.fromkeys(all_injection_cats)),
        evidence_digest=digest,
        nodes=tuple(nodes),
        edges=tuple(edges),
    )


def map_cve_response(
    cve_id: str,
    raw_response: Mapping[str, Any],
    *,
    evidence_digest: str | None = None,
    sanitizer: RAGSanitizer | None = None,
    device_asset_id: str | None = None,
    investigation_id: UUID | None = None,
    from_offline_fixture: bool = False,
) -> OpenCTIEnrichmentResult:
    """Map an OpenCTI GraphQL `vulnerabilities` response into CVE exploitability + KG nodes."""
    norm_cve = normalize_indicator_value("cve", cve_id)
    digest = _canonical_digest(raw_response, evidence_digest)
    rag_sanitizer = sanitizer or RAGSanitizer()

    data_block = _as_mapping(raw_response.get("data"))
    vuln_nodes = _extract_edges_nodes(data_block.get("vulnerabilities"))
    if not vuln_nodes:
        return OpenCTIEnrichmentResult(
            indicator_type="cve",
            indicator_value=norm_cve,
            found=False,
            from_offline_fixture=from_offline_fixture,
            evidence_digest=digest,
        )

    vuln = vuln_nodes[0]
    stix_id = str(vuln.get("standard_id") or vuln.get("id") or "") or None
    raw_cvss = vuln.get("x_opencti_cvss_base_score", 5.0)
    try:
        cvss_score = max(0.0, min(10.0, float(raw_cvss)))
    except (TypeError, ValueError):
        cvss_score = 5.0

    severity = _cvss_to_severity(cvss_score, vuln.get("x_opencti_cvss_base_severity"))
    kev_listed = bool(vuln.get("x_opencti_cisa_kev", False))
    exploit_avail = bool(vuln.get("x_opencti_exploit_available", kev_listed))

    epss_raw = vuln.get("x_opencti_epss_score")
    epss_score: float | None = None
    if epss_raw is not None:
        try:
            epss_score = max(0.0, min(1.0, float(epss_raw)))
        except (TypeError, ValueError):
            epss_score = None

    raw_desc = str(vuln.get("description") or "")
    sanitized_desc, desc_flagged, desc_cats = _sanitize_external_text(raw_desc, rag_sanitizer)

    refs: list[str] = []
    for ref in _extract_edges_nodes(vuln.get("externalReferences")):
        url = ref.get("url")
        if isinstance(url, str) and url.strip() and url.strip() not in refs:
            refs.append(url.strip())

    labels = _extract_labels(vuln)
    confidence = _normalize_confidence(vuln.get("confidence"), default=0.85)
    reputation = round(min(100.0, cvss_score * 10.0), 2)
    verdict: ThreatVerdict = (
        "malicious" if (kev_listed or exploit_avail or cvss_score >= 7.0) else "suspicious"
    )

    cve_ctx = CveExploitabilityContext(
        cve_id=norm_cve,
        cvss_score=cvss_score,
        severity=severity,
        kev_listed=kev_listed,
        exploit_available=exploit_avail,
        epss_score=epss_score,
        description_sanitized=sanitized_desc,
        injection_flagged=desc_flagged,
        references=tuple(refs),
    )

    now = datetime.now(UTC)
    vuln_graph_node = VulnerabilityNode(
        cve_id=norm_cve,
        cvss_score=cvss_score,
        kev_listed=kev_listed,
        exploit_available=exploit_avail,
    ).to_graph_node()

    nodes: list[GraphNode] = [vuln_graph_node]
    edges: list[GraphEdge] = []
    if device_asset_id:
        dev_node = DeviceNode(asset_id=device_asset_id, hostname=device_asset_id).to_graph_node()
        nodes.append(dev_node)
        edges.append(
            GraphEdge(
                edge_type=EdgeType.AFFECTED_BY,
                source_id=dev_node.node_id,
                source_label=NodeLabel.DEVICE,
                target_id=vuln_graph_node.node_id,
                target_label=NodeLabel.VULNERABILITY,
                first_seen=now,
                last_seen=now,
                confidence=confidence,
                evidence_ref=digest,
                investigation_id=investigation_id,
                properties={"source_integration": "opencti"},
            )
        )

    return OpenCTIEnrichmentResult(
        indicator_type="cve",
        indicator_value=norm_cve,
        found=True,
        from_offline_fixture=from_offline_fixture,
        stix_id=stix_id,
        entity_type="Vulnerability",
        reputation_score=reputation,
        confidence=confidence,
        verdict=verdict,
        labels=labels,
        cve_context=cve_ctx,
        sanitized_description=sanitized_desc,
        injection_flagged=desc_flagged,
        injection_categories=desc_cats,
        evidence_digest=digest,
        nodes=tuple(nodes),
        edges=tuple(edges),
    )
