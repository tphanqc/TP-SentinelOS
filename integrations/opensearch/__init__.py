"""OpenSearch log analytics connector with DSL-injection-safe parameterized queries."""

from integrations.opensearch.client import (
    DEFAULT_INDEX_PATTERNS,
    AggregationSpec,
    AggregationType,
    FieldFilter,
    FilterOp,
    OpenSearchConnector,
    OpenSearchHit,
    OpenSearchIndexProfile,
    OpenSearchQuery,
    OpenSearchQueryError,
    OpenSearchQueryResult,
)

__all__ = [
    "DEFAULT_INDEX_PATTERNS",
    "AggregationSpec",
    "AggregationType",
    "FieldFilter",
    "FilterOp",
    "OpenSearchConnector",
    "OpenSearchHit",
    "OpenSearchIndexProfile",
    "OpenSearchQuery",
    "OpenSearchQueryError",
    "OpenSearchQueryResult",
]
