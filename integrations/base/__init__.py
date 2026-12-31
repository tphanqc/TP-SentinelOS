"""Normalized base framework for TP-SentinelOS external security integrations."""

from integrations.base.connector import (
    BaseIntegrationConnector,
    CircuitBreakerState,
    ConnectorCapabilities,
    ConnectorCapabilityError,
    ConnectorCircuitOpenError,
    ConnectorConfig,
    ConnectorError,
    ConnectorHealth,
    ConnectorHealthStatus,
    ConnectorMetrics,
    ConnectorRateLimitError,
    ConnectorRequestError,
    TokenBucketRateLimiter,
)

__all__ = [
    "BaseIntegrationConnector",
    "CircuitBreakerState",
    "ConnectorCapabilities",
    "ConnectorCapabilityError",
    "ConnectorCircuitOpenError",
    "ConnectorConfig",
    "ConnectorError",
    "ConnectorHealth",
    "ConnectorHealthStatus",
    "ConnectorMetrics",
    "ConnectorRateLimitError",
    "ConnectorRequestError",
    "TokenBucketRateLimiter",
]
