"""DSL-injection-safe OpenSearch log analytics connector with bounded pagination."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.configuration.telemetry import TelemetryRuntime
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import (
    BaseIntegrationConnector,
    ConnectorConfig,
    ConnectorError,
    ConnectorHealth,
    ConnectorRequestError,
)
from security.secrets.vault_adapter import SecretsProvider

OpenSearchIndexProfile = Literal["wazuh", "suricata", "zeek", "auth"]
FilterOp = Literal["eq", "in", "gte", "lte", "gt", "lt", "exists", "match_phrase", "prefix"]
AggregationType = Literal["terms", "date_histogram", "cardinality", "sum", "avg"]

DEFAULT_INDEX_PATTERNS: dict[OpenSearchIndexProfile, str] = {
    "wazuh": "wazuh-alerts-*",
    "suricata": "suricata-eve-*",
    "zeek": "zeek-*",
    "auth": "auth-logs-*",
}

_SAFE_FIELD_RE = re.compile(r"^[A-Za-z0-9_@.-]{1,128}$")
_SAFE_AGG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_SAFE_INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9_.*-]{0,127}$")
_ALLOWED_CALENDAR_INTERVALS: frozenset[str] = frozenset(
    {"1m", "5m", "15m", "30m", "1h", "6h", "1d"}
)
_FORBIDDEN_FIELD_TOKENS: tuple[str, ...] = ("..", "__", "script", "$", "{", "}", "*")


class OpenSearchQueryError(ConnectorError):
    """Raised when a query violates DSL-injection safety or pagination bounds."""


class FieldFilter(BaseModel):
    """Parameterized, injection-safe structured field filter compiled into OpenSearch DSL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(min_length=1, max_length=128)
    op: FilterOp = "eq"
    value: str | int | float | bool | tuple[str | int | float, ...] | None = None

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_FIELD_RE.match(cleaned):
            msg = f"Unsafe OpenSearch field name: {value!r}"
            raise ValueError(msg)
        lowered = cleaned.lower()
        if any(tok in lowered for tok in _FORBIDDEN_FIELD_TOKENS):
            msg = f"Forbidden token in OpenSearch field name: {value!r}"
            raise ValueError(msg)
        return cleaned

    def to_dsl(self) -> dict[str, Any]:
        """Compile this typed filter into a strict OpenSearch `bool.filter` clause."""
        if self.op == "exists":
            return {"exists": {"field": self.field}}
        if self.value is None:
            msg = f"Filter op {self.op!r} on field {self.field!r} requires a non-null value"
            raise OpenSearchQueryError(msg)
        if self.op == "eq":
            if isinstance(self.value, tuple):
                msg = "Filter op 'eq' requires a scalar value, not a tuple"
                raise OpenSearchQueryError(msg)
            return {"term": {self.field: self.value}}
        if self.op == "in":
            vals = list(self.value) if isinstance(self.value, tuple) else [self.value]
            if not vals or len(vals) > 256:
                msg = "Filter op 'in' requires between 1 and 256 values"
                raise OpenSearchQueryError(msg)
            return {"terms": {self.field: vals}}
        if self.op in {"gte", "lte", "gt", "lt"}:
            if isinstance(self.value, tuple):
                msg = f"Range op {self.op!r} requires a scalar value"
                raise OpenSearchQueryError(msg)
            return {"range": {self.field: {self.op: self.value}}}
        if self.op == "match_phrase":
            if not isinstance(self.value, str):
                msg = "Filter op 'match_phrase' requires a string value"
                raise OpenSearchQueryError(msg)
            return {"match_phrase": {self.field: self.value}}
        if self.op == "prefix":
            if not isinstance(self.value, str):
                msg = "Filter op 'prefix' requires a string value"
                raise OpenSearchQueryError(msg)
            return {"prefix": {self.field: {"value": self.value}}}
        msg = f"Unsupported filter op: {self.op!r}"
        raise OpenSearchQueryError(msg)


class AggregationSpec(BaseModel):
    """Parameterized, bounded OpenSearch aggregation specification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64)
    agg_type: AggregationType
    field: str = Field(min_length=1, max_length=128)
    size: int = Field(default=10, ge=1, le=100)
    calendar_interval: str = "1h"

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_AGG_NAME_RE.match(cleaned):
            msg = f"Unsafe aggregation name: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_FIELD_RE.match(cleaned) or any(
            tok in cleaned.lower() for tok in _FORBIDDEN_FIELD_TOKENS
        ):
            msg = f"Unsafe aggregation field name: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("calendar_interval")
    @classmethod
    def _validate_interval(cls, value: str) -> str:
        if value not in _ALLOWED_CALENDAR_INTERVALS:
            msg = f"Unsupported date_histogram interval: {value!r}"
            raise ValueError(msg)
        return value

    def to_dsl(self) -> dict[str, Any]:
        """Compile this aggregation specification into safe OpenSearch `aggs` DSL."""
        if self.agg_type == "terms":
            return {"terms": {"field": self.field, "size": self.size}}
        if self.agg_type == "date_histogram":
            return {
                "date_histogram": {
                    "field": self.field,
                    "calendar_interval": self.calendar_interval,
                }
            }
        return {self.agg_type: {"field": self.field}}


class OpenSearchQuery(BaseModel):
    """Typed, injection-safe search request targeting an allowlisted OpenSearch index."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index: str = Field(min_length=1, max_length=128)
    filters: tuple[FieldFilter, ...] = ()
    since: datetime | None = None
    until: datetime | None = None
    timestamp_field: str = "@timestamp"
    page_size: int = Field(default=100, ge=1, le=1000)
    search_after: tuple[Any, ...] | None = None
    sort_order: Literal["asc", "desc"] = "desc"
    source_fields: tuple[str, ...] = ()
    aggregations: tuple[AggregationSpec, ...] = ()

    @field_validator("timestamp_field")
    @classmethod
    def _validate_ts_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_FIELD_RE.match(cleaned):
            msg = f"Unsafe timestamp field: {value!r}"
            raise ValueError(msg)
        return cleaned

    @field_validator("source_fields")
    @classmethod
    def _validate_source_fields(cls, fields: tuple[str, ...]) -> tuple[str, ...]:
        for fld in fields:
            if not _SAFE_FIELD_RE.match(fld):
                msg = f"Unsafe _source field: {fld!r}"
                raise ValueError(msg)
        return fields


class OpenSearchHit(BaseModel):
    """Normalized document hit returned by OpenSearch."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index: str
    doc_id: str
    score: float | None = None
    source: dict[str, Any] = Field(default_factory=dict)
    sort_cursor: tuple[Any, ...] = ()


class OpenSearchQueryResult(BaseModel):
    """Structured result of an OpenSearch search with pagination cursor and evidence digest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index: str
    total_hits: int = Field(default=0, ge=0)
    hits: tuple[OpenSearchHit, ...] = ()
    aggregations: dict[str, Any] = Field(default_factory=dict)
    next_search_after: tuple[Any, ...] | None = None
    took_ms: int = Field(default=0, ge=0)
    evidence_digest: str


def _validate_index_name(index: str, allowed_indices: frozenset[str]) -> str:
    cleaned = index.strip().lower()
    if (
        not cleaned
        or cleaned in {"*", "_all"}
        or ".." in cleaned
        or "/" in cleaned
        or "?" in cleaned
        or "," in cleaned
        or not _SAFE_INDEX_RE.match(cleaned)
    ):
        msg = f"Unsafe OpenSearch index target rejected: {index!r}"
        raise OpenSearchQueryError(msg)
    if cleaned not in allowed_indices:
        msg = f"OpenSearch index {cleaned!r} is not in the configured allowlist"
        raise OpenSearchQueryError(msg)
    return cleaned


class OpenSearchConnector(BaseIntegrationConnector):
    """Read-only, DSL-injection-safe OpenSearch connector for SOC log analytics."""

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        index_profiles: Mapping[OpenSearchIndexProfile, str] | None = None,
        extra_allowed_indices: Sequence[str] = (),
        secrets_provider: SecretsProvider | None = None,
        evidence_store: EvidenceStore | None = None,
        telemetry: TelemetryRuntime | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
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
        self._index_profiles: dict[OpenSearchIndexProfile, str] = dict(DEFAULT_INDEX_PATTERNS)
        if index_profiles:
            self._index_profiles.update(index_profiles)
        self._allowed_indices: frozenset[str] = frozenset(
            {*(v.strip().lower() for v in self._index_profiles.values()),
             *(idx.strip().lower() for idx in extra_allowed_indices)}
        )

    @property
    def allowed_indices(self) -> frozenset[str]:
        """Return the allowlisted OpenSearch index names/patterns."""
        return self._allowed_indices

    def resolve_index(self, profile_or_index: str) -> str:
        """Resolve a logical profile (`wazuh`/`suricata`/`zeek`/`auth`) or allowlisted index."""
        lowered = profile_or_index.strip().lower()
        profile_map = {str(k): v for k, v in self._index_profiles.items()}
        candidate = profile_map.get(lowered, lowered)
        return _validate_index_name(candidate, self._allowed_indices)

    def build_dsl(self, query: OpenSearchQuery) -> dict[str, Any]:
        """Compile a typed `OpenSearchQuery` into a strict, injection-safe JSON DSL body."""
        filter_clauses: list[dict[str, Any]] = [flt.to_dsl() for flt in query.filters]

        if query.since is not None or query.until is not None:
            time_range: dict[str, str] = {}
            if query.since is not None:
                time_range["gte"] = query.since.astimezone(UTC).isoformat()
            if query.until is not None:
                time_range["lte"] = query.until.astimezone(UTC).isoformat()
            filter_clauses.append({"range": {query.timestamp_field: time_range}})

        body: dict[str, Any] = {
            "size": query.page_size,
            "track_total_hits": True,
            "query": {"bool": {"filter": filter_clauses}},
            "sort": [
                {query.timestamp_field: {"order": query.sort_order}},
                {"_id": {"order": "asc"}},
            ],
        }
        if query.search_after is not None:
            body["search_after"] = list(query.search_after)
        if query.source_fields:
            body["_source"] = list(query.source_fields)
        if query.aggregations:
            body["aggs"] = {agg.name: agg.to_dsl() for agg in query.aggregations}
        return body

    async def _build_auth(
        self,
        *,
        investigation_id: UUID | None = None,
    ) -> tuple[dict[str, str], tuple[str, str] | None]:
        headers: dict[str, str] = {}
        basic_auth: tuple[str, str] | None = None
        if self._secrets_provider is None:
            return headers, basic_auth
        if "api_key" in self.config.secret_refs:
            secret = await self.resolve_secret(
                "api_key",
                purpose="opensearch_query_auth",
                investigation_id=investigation_id,
            )
            headers["Authorization"] = f"ApiKey {secret.reveal()}"
        elif "username" in self.config.secret_refs and "password" in self.config.secret_refs:
            user = await self.resolve_secret(
                "username",
                purpose="opensearch_query_auth",
                investigation_id=investigation_id,
            )
            pwd = await self.resolve_secret(
                "password",
                purpose="opensearch_query_auth",
                investigation_id=investigation_id,
            )
            basic_auth = (user.reveal(), pwd.reveal())
        return headers, basic_auth

    async def health_check(self) -> ConnectorHealth:
        """Query OpenSearch `/_cluster/health` to verify cluster availability."""
        try:
            headers, basic_auth = await self._build_auth()
            response, _digest, _rec = await self.request(
                "GET",
                "/_cluster/health",
                operation="health_check",
                mode="read",
                headers=headers or None,
                auth=basic_auth,
                archive_response=False,
            )
            body = response.json()
            cluster_status = str(body.get("status", "unknown")).lower()
            mapped_status: Literal["healthy", "degraded", "unhealthy"] = (
                "healthy"
                if cluster_status == "green"
                else ("degraded" if cluster_status == "yellow" else "unhealthy")
            )
            return ConnectorHealth(
                connector_id=self.connector_id,
                integration_type=self.integration_type,
                status=mapped_status,
                circuit_state=self.circuit_state,
                consecutive_failures=self._consecutive_failures,
                detail=f"OpenSearch cluster status: {cluster_status}",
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

    async def search(
        self,
        query: OpenSearchQuery,
        *,
        investigation_id: UUID | None = None,
    ) -> OpenSearchQueryResult:
        """Execute a single bounded, parameterized OpenSearch `_search` request."""
        resolved_index = self.resolve_index(query.index)
        dsl_body = self.build_dsl(query)
        headers, basic_auth = await self._build_auth(investigation_id=investigation_id)

        response, digest, _rec = await self.request(
            "POST",
            f"/{resolved_index}/_search",
            operation="search",
            mode="read",
            json_body=dsl_body,
            headers=headers or None,
            auth=basic_auth,
            investigation_id=investigation_id,
        )
        payload = response.json()
        if not isinstance(payload, Mapping):
            msg = "OpenSearch _search response was not a JSON object"
            raise ConnectorRequestError(msg, status_code=response.status_code, retryable=False)

        raw_hits_block = payload.get("hits")
        hits_block: Mapping[str, Any] = (
            raw_hits_block if isinstance(raw_hits_block, Mapping) else {}
        )
        raw_total = hits_block.get("total", 0)
        if isinstance(raw_total, Mapping):
            total_hits = max(0, int(raw_total.get("value", 0)))
        else:
            total_hits = max(0, int(raw_total or 0))

        raw_hits_val = hits_block.get("hits")
        raw_hits: list[Any] = raw_hits_val if isinstance(raw_hits_val, list) else []
        parsed_hits: list[OpenSearchHit] = []
        for item in raw_hits:
            if not isinstance(item, Mapping):
                continue
            src = item.get("_source")
            sort_vals = item.get("sort")
            raw_score = item.get("_score")
            parsed_hits.append(
                OpenSearchHit(
                    index=str(item.get("_index") or resolved_index),
                    doc_id=str(item.get("_id") or ""),
                    score=float(raw_score) if isinstance(raw_score, (int, float)) else None,
                    source=dict(src) if isinstance(src, Mapping) else {},
                    sort_cursor=tuple(sort_vals) if isinstance(sort_vals, list) else (),
                )
            )

        next_cursor = (
            parsed_hits[-1].sort_cursor
            if parsed_hits and len(parsed_hits) == query.page_size and parsed_hits[-1].sort_cursor
            else None
        )
        aggs = payload.get("aggregations")
        return OpenSearchQueryResult(
            index=resolved_index,
            total_hits=total_hits,
            hits=tuple(parsed_hits),
            aggregations=dict(aggs) if isinstance(aggs, Mapping) else {},
            next_search_after=next_cursor,
            took_ms=max(0, int(payload.get("took", 0) or 0)),
            evidence_digest=digest,
        )

    async def search_paginated(
        self,
        query: OpenSearchQuery,
        *,
        max_pages: int = 5,
        max_total_hits: int = 2000,
        investigation_id: UUID | None = None,
    ) -> list[OpenSearchHit]:
        """Paginate deterministically using `search_after` up to strict safety caps."""
        if max_pages < 1 or max_pages > 50:
            msg = "max_pages must be between 1 and 50"
            raise OpenSearchQueryError(msg)
        if max_total_hits < 1 or max_total_hits > 10_000:
            msg = "max_total_hits must be between 1 and 10000"
            raise OpenSearchQueryError(msg)

        collected: list[OpenSearchHit] = []
        cursor = query.search_after
        for _page in range(max_pages):
            remaining = max_total_hits - len(collected)
            if remaining <= 0:
                break
            page_query = query.model_copy(
                update={
                    "page_size": min(query.page_size, remaining),
                    "search_after": cursor,
                }
            )
            result = await self.search(page_query, investigation_id=investigation_id)
            collected.extend(result.hits)
            if not result.next_search_after or len(result.hits) < page_query.page_size:
                break
            cursor = result.next_search_after
        return collected[:max_total_hits]

    # ------------------------------------------------------------------
    # Typed SOC Index Helpers (Wazuh, Suricata, Zeek, Auth)
    # ------------------------------------------------------------------

    async def search_wazuh_alerts(
        self,
        *,
        agent_name: str | None = None,
        min_rule_level: int | None = None,
        rule_id: str | None = None,
        src_ip: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        page_size: int = 100,
        investigation_id: UUID | None = None,
    ) -> OpenSearchQueryResult:
        """Query the Wazuh alerts index using safe parameterized filters."""
        filters: list[FieldFilter] = []
        if agent_name:
            filters.append(FieldFilter(field="agent.name", op="eq", value=agent_name))
        if min_rule_level is not None:
            filters.append(FieldFilter(field="rule.level", op="gte", value=min_rule_level))
        if rule_id:
            filters.append(FieldFilter(field="rule.id", op="eq", value=rule_id))
        if src_ip:
            filters.append(FieldFilter(field="data.srcip", op="eq", value=src_ip))
        return await self.search(
            OpenSearchQuery(
                index="wazuh",
                filters=tuple(filters),
                since=since,
                until=until,
                page_size=page_size,
            ),
            investigation_id=investigation_id,
        )

    async def search_suricata_events(
        self,
        *,
        eve_type: str | None = None,
        src_ip: str | None = None,
        dest_ip: str | None = None,
        signature_id: int | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        page_size: int = 100,
        investigation_id: UUID | None = None,
    ) -> OpenSearchQueryResult:
        """Query the Suricata EVE index using safe parameterized filters."""
        filters: list[FieldFilter] = []
        if eve_type:
            filters.append(FieldFilter(field="event_type", op="eq", value=eve_type))
        if src_ip:
            filters.append(FieldFilter(field="src_ip", op="eq", value=src_ip))
        if dest_ip:
            filters.append(FieldFilter(field="dest_ip", op="eq", value=dest_ip))
        if signature_id is not None:
            filters.append(FieldFilter(field="alert.signature_id", op="eq", value=signature_id))
        return await self.search(
            OpenSearchQuery(
                index="suricata",
                filters=tuple(filters),
                since=since,
                until=until,
                page_size=page_size,
            ),
            investigation_id=investigation_id,
        )

    async def search_zeek_logs(
        self,
        *,
        log_type: str | None = None,
        orig_h: str | None = None,
        resp_h: str | None = None,
        domain: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        page_size: int = 100,
        investigation_id: UUID | None = None,
    ) -> OpenSearchQueryResult:
        """Query the Zeek telemetry index using safe parameterized filters."""
        filters: list[FieldFilter] = []
        if log_type:
            filters.append(FieldFilter(field="zeek.log_type", op="eq", value=log_type))
        if orig_h:
            filters.append(FieldFilter(field="id.orig_h", op="eq", value=orig_h))
        if resp_h:
            filters.append(FieldFilter(field="id.resp_h", op="eq", value=resp_h))
        if domain:
            filters.append(FieldFilter(field="query", op="eq", value=domain.lower()))
        return await self.search(
            OpenSearchQuery(
                index="zeek",
                filters=tuple(filters),
                since=since,
                until=until,
                page_size=page_size,
            ),
            investigation_id=investigation_id,
        )

    async def search_auth_logs(
        self,
        *,
        username: str | None = None,
        src_ip: str | None = None,
        outcome: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        page_size: int = 100,
        investigation_id: UUID | None = None,
    ) -> OpenSearchQueryResult:
        """Query the centralized authentication log index using safe parameterized filters."""
        filters: list[FieldFilter] = []
        if username:
            filters.append(FieldFilter(field="user.name", op="eq", value=username))
        if src_ip:
            filters.append(FieldFilter(field="source.ip", op="eq", value=src_ip))
        if outcome:
            filters.append(FieldFilter(field="event.outcome", op="eq", value=outcome))
        return await self.search(
            OpenSearchQuery(
                index="auth",
                filters=tuple(filters),
                since=since,
                until=until,
                page_size=page_size,
            ),
            investigation_id=investigation_id,
        )

    async def aggregate_top_values(
        self,
        index: str,
        *,
        field: str,
        size: int = 10,
        filters: Sequence[FieldFilter] = (),
        since: datetime | None = None,
        until: datetime | None = None,
        investigation_id: UUID | None = None,
    ) -> tuple[list[tuple[Any, int]], str]:
        """Run a bounded `terms` aggregation and return `(key, doc_count)` pairs + evidence hash."""
        result = await self.search(
            OpenSearchQuery(
                index=index,
                filters=tuple(filters),
                since=since,
                until=until,
                page_size=1,
                aggregations=(
                    AggregationSpec(name="top_values", agg_type="terms", field=field, size=size),
                ),
            ),
            investigation_id=investigation_id,
        )
        top_block = result.aggregations.get("top_values", {})
        buckets = top_block.get("buckets", []) if isinstance(top_block, Mapping) else []
        pairs: list[tuple[Any, int]] = []
        for bucket in buckets:
            if isinstance(bucket, Mapping) and "key" in bucket:
                pairs.append((bucket["key"], int(bucket.get("doc_count", 0))))
        return pairs, result.evidence_digest
