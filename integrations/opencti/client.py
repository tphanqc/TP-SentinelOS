"""OpenCTI GraphQL Threat Intelligence connector with TTL cache, fixtures, and KG sync."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field

from core.configuration.telemetry import TelemetryRuntime
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import (
    BaseIntegrationConnector,
    ConnectorConfig,
    ConnectorError,
    ConnectorHealth,
    ConnectorRequestError,
)
from integrations.opencti.mapper import (
    OpenCTIEnrichmentResult,
    OpenCTIIndicatorType,
    map_cve_response,
    map_observable_response,
    normalize_indicator_value,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService
from intelligence.rag.sanitizer import RAGSanitizer
from security.secrets.vault_adapter import SecretsProvider

_GQL_HEALTH_QUERY = "query OpenCTIHealth { about { version } }"

_GQL_OBSERVABLE_ENRICHMENT = """
query EnrichObservable($value: String!, $types: [String!]) {
  stixCyberObservables(
    types: $types
    filters: {
      mode: and
      filters: [{ key: "value", values: [$value], operator: eq }]
      filterGroups: []
    }
    first: 5
  ) {
    edges {
      node {
        id
        standard_id
        entity_type
        x_opencti_score
        x_opencti_description
        confidence
        objectLabel {
          edges { node { value } }
        }
        indicators {
          edges {
            node {
              id
              name
              description
              confidence
              x_opencti_score
            }
          }
        }
        stixCoreRelationships {
          edges {
            node {
              relationship_type
              confidence
              to {
                ... on ThreatActor { id standard_id entity_type name description }
                ... on IntrusionSet {
                  id standard_id entity_type name description
                  attackPatterns { edges { node { x_mitre_id name } } }
                }
                ... on Campaign {
                  id standard_id entity_type name description
                  attackPatterns { edges { node { x_mitre_id name } } }
                }
                ... on Malware { id standard_id entity_type name description }
                ... on AttackPattern { id standard_id entity_type name x_mitre_id }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()

_GQL_CVE_ENRICHMENT = """
query EnrichCVE($cve: String!) {
  vulnerabilities(
    filters: {
      mode: and
      filters: [{ key: "name", values: [$cve], operator: eq }]
      filterGroups: []
    }
    first: 5
  ) {
    edges {
      node {
        id
        standard_id
        name
        description
        confidence
        x_opencti_cvss_base_score
        x_opencti_cvss_base_severity
        x_opencti_cisa_kev
        x_opencti_epss_score
        x_opencti_exploit_available
        objectLabel {
          edges { node { value } }
        }
        externalReferences {
          edges { node { url source_name } }
        }
      }
    }
  }
}
""".strip()

_OBSERVABLE_STIX_TYPES: dict[str, list[str]] = {
    "ip": ["IPv4-Addr", "IPv6-Addr"],
    "domain": ["Domain-Name"],
    "sha256": ["StixFile"],
}


class OpenCTICacheStats(BaseModel):
    """Cache performance counters for `OpenCTIConnector`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entries: int = Field(default=0, ge=0)
    hits: int = Field(default=0, ge=0)
    misses: int = Field(default=0, ge=0)


@dataclass
class _CacheEntry:
    result: OpenCTIEnrichmentResult
    expires_at: float


class OpenCTIConnector(BaseIntegrationConnector):
    """Read-only OpenCTI GraphQL Threat Intelligence connector with TTL cache & fixtures."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        sanitizer: RAGSanitizer | None = None,
        telemetry: TelemetryRuntime | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        graphql_path: str = "/graphql",
        cache_ttl_seconds: float = 300.0,
        negative_cache_ttl_seconds: float = 60.0,
        offline_fixtures: Mapping[tuple[OpenCTIIndicatorType, str], Mapping[str, Any]]
        | None = None,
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
        self._sanitizer = sanitizer or RAGSanitizer()
        self._graphql_path = graphql_path
        self._cache_ttl = max(0.0, cache_ttl_seconds)
        self._neg_cache_ttl = max(0.0, negative_cache_ttl_seconds)

        self._cache: dict[tuple[OpenCTIIndicatorType, str], _CacheEntry] = {}
        self._cache_hits = 0
        self._cache_misses = 0

        self._fixtures: dict[tuple[OpenCTIIndicatorType, str], dict[str, Any]] = {}
        if offline_fixtures:
            for (itype, raw_val), payload in offline_fixtures.items():
                self.register_offline_fixture(itype, raw_val, payload)

    def register_offline_fixture(
        self,
        indicator_type: OpenCTIIndicatorType,
        value: str,
        raw_response: Mapping[str, Any],
    ) -> None:
        """Register an offline GraphQL response fixture for deterministic lab/test enrichment."""
        norm = normalize_indicator_value(indicator_type, value)
        self._fixtures[(indicator_type, norm)] = dict(raw_response)

    def clear_cache(self) -> None:
        """Flush all cached enrichment entries."""
        self._cache.clear()

    def cache_stats(self) -> OpenCTICacheStats:
        """Return cache hit/miss counters and current active entry count."""
        now = self._clock()
        active = sum(1 for entry in self._cache.values() if entry.expires_at > now)
        return OpenCTICacheStats(
            entries=active,
            hits=self._cache_hits,
            misses=self._cache_misses,
        )

    async def _graphql(
        self,
        *,
        operation: str,
        query: str,
        variables: Mapping[str, Any] | None = None,
        investigation_id: UUID | None = None,
        archive_response: bool = True,
    ) -> tuple[dict[str, Any], str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._secrets_provider is not None and "api_token" in self.config.secret_refs:
            token_secret = await self.resolve_secret(
                "api_token",
                purpose=f"opencti_{operation}",
                investigation_id=investigation_id,
            )
            headers["Authorization"] = f"Bearer {token_secret.reveal()}"

        body: dict[str, Any] = {"query": query}
        if variables is not None:
            body["variables"] = dict(variables)

        response, digest, _rec = await self.request(
            "POST",
            self._graphql_path,
            operation=operation,
            mode="read",
            json_body=body,
            headers=headers,
            archive_response=archive_response,
            investigation_id=investigation_id,
        )
        parsed = response.json()
        if not isinstance(parsed, dict):
            msg = f"OpenCTI GraphQL {operation} did not return a JSON object"
            raise ConnectorRequestError(msg, status_code=response.status_code, retryable=False)

        gql_errors = parsed.get("errors")
        if isinstance(gql_errors, list) and gql_errors:
            first_msg = str(
                gql_errors[0].get("message", "GraphQL error")
                if isinstance(gql_errors[0], Mapping)
                else gql_errors[0]
            )
            raise ConnectorRequestError(
                f"OpenCTI GraphQL error in {operation}: {first_msg}",
                status_code=response.status_code,
                retryable=False,
            )

        return parsed, digest

    async def _sync_to_graph(self, result: OpenCTIEnrichmentResult) -> None:
        if self._kg is None or not result.found:
            return
        for node in result.nodes:
            await self._kg.upsert_node(node)
        for edge in result.edges:
            await self._kg.upsert_edge(edge)

    async def health_check(self) -> ConnectorHealth:
        """Query OpenCTI `{ about { version } }` to verify API and token health."""
        try:
            payload, _digest = await self._graphql(
                operation="health_check",
                query=_GQL_HEALTH_QUERY,
                archive_response=False,
            )
            about = (payload.get("data") or {}).get("about") or {}
            version = str(about.get("version") or "")
            return ConnectorHealth(
                connector_id=self.connector_id,
                integration_type=self.integration_type,
                status="healthy",
                circuit_state=self.circuit_state,
                consecutive_failures=self._consecutive_failures,
                detail=f"OpenCTI reachable (v{version})" if version else "OpenCTI reachable",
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

    async def enrich_indicator(
        self,
        indicator_type: OpenCTIIndicatorType,
        value: str,
        *,
        device_asset_id: str | None = None,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        bypass_cache: bool = False,
    ) -> OpenCTIEnrichmentResult:
        """Enrich an IP, domain, SHA-256 hash, or CVE with cache, fixtures, RAGSanitizer & KG."""
        self.enforce_capability(mode="read", operation=f"enrich_{indicator_type}")
        norm_val = normalize_indicator_value(indicator_type, value)
        cache_key = (indicator_type, norm_val)

        # 1. Serve from TTL cache BEFORE consuming any rate-limiter tokens
        now = self._clock()
        if not bypass_cache:
            cached = self._cache.get(cache_key)
            if cached is not None and cached.expires_at > now:
                self._cache_hits += 1
                return cached.result.model_copy(update={"from_cache": True})
        self._cache_misses += 1

        # 2. Check offline fixture store first (deterministic lab / air-gapped operation)
        from_fixture = False
        if cache_key in self._fixtures:
            raw_payload: Mapping[str, Any] = self._fixtures[cache_key]
            digest, _rec = self.archive_evidence(
                raw_payload,
                operation=f"enrich_{indicator_type}_fixture",
                investigation_id=investigation_id,
                metadata={
                    "indicator_type": indicator_type,
                    "indicator_value": norm_val,
                    "offline_fixture": True,
                },
            )
            from_fixture = True
        else:
            # 3. Execute live parameterized GraphQL query
            if indicator_type == "cve":
                raw_payload, digest = await self._graphql(
                    operation="enrich_cve",
                    query=_GQL_CVE_ENRICHMENT,
                    variables={"cve": norm_val},
                    investigation_id=investigation_id,
                )
            else:
                raw_payload, digest = await self._graphql(
                    operation=f"enrich_{indicator_type}",
                    query=_GQL_OBSERVABLE_ENRICHMENT,
                    variables={
                        "value": norm_val,
                        "types": _OBSERVABLE_STIX_TYPES[indicator_type],
                    },
                    investigation_id=investigation_id,
                )

        # 4. Map STIX2 payload with RAGSanitizer & extract KG nodes/edges
        if indicator_type == "cve":
            result = map_cve_response(
                norm_val,
                raw_payload,
                evidence_digest=digest,
                sanitizer=self._sanitizer,
                device_asset_id=device_asset_id,
                investigation_id=investigation_id,
                from_offline_fixture=from_fixture,
            )
        else:
            result = map_observable_response(
                indicator_type,
                norm_val,
                raw_payload,
                evidence_digest=digest,
                sanitizer=self._sanitizer,
                investigation_id=investigation_id,
                from_offline_fixture=from_fixture,
            )

        # 5. Populate TTL cache (shorter TTL for misses so fresh threat intel appears quickly)
        ttl = self._cache_ttl if result.found else self._neg_cache_ttl
        if ttl > 0.0:
            self._cache[cache_key] = _CacheEntry(result=result, expires_at=self._clock() + ttl)

        if sync_graph:
            await self._sync_to_graph(result)

        return result

    async def enrich_ip(
        self,
        ip: str,
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        bypass_cache: bool = False,
    ) -> OpenCTIEnrichmentResult:
        """Enrich an IPv4/IPv6 address against OpenCTI observables and campaigns."""
        return await self.enrich_indicator(
            "ip",
            ip,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
            bypass_cache=bypass_cache,
        )

    async def enrich_domain(
        self,
        domain: str,
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        bypass_cache: bool = False,
    ) -> OpenCTIEnrichmentResult:
        """Enrich an FQDN domain against OpenCTI observables and campaigns."""
        return await self.enrich_indicator(
            "domain",
            domain,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
            bypass_cache=bypass_cache,
        )

    async def enrich_file_hash(
        self,
        sha256: str,
        *,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        bypass_cache: bool = False,
    ) -> OpenCTIEnrichmentResult:
        """Enrich a SHA-256 file hash against OpenCTI StixFile observables."""
        return await self.enrich_indicator(
            "sha256",
            sha256,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
            bypass_cache=bypass_cache,
        )

    async def enrich_cve(
        self,
        cve_id: str,
        *,
        device_asset_id: str | None = None,
        investigation_id: UUID | None = None,
        sync_graph: bool = True,
        bypass_cache: bool = False,
    ) -> OpenCTIEnrichmentResult:
        """Enrich a CVE identifier with CVSS, CISA KEV, EPSS, and exploitability context."""
        return await self.enrich_indicator(
            "cve",
            cve_id,
            device_asset_id=device_asset_id,
            investigation_id=investigation_id,
            sync_graph=sync_graph,
            bypass_cache=bypass_cache,
        )
