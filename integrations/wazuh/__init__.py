"""Wazuh SIEM/EDR integration connector and alert/telemetry normalizer."""

from integrations.wazuh.client import WazuhConnector
from integrations.wazuh.normalizer import (
    WazuhAgentStatus,
    WazuhFimEvent,
    WazuhNormalizedBundle,
    WazuhPackageRecord,
    WazuhProcessRecord,
    WazuhVulnerabilityRecord,
    map_wazuh_level_to_severity,
    normalize_wazuh_alert,
)

__all__ = [
    "WazuhAgentStatus",
    "WazuhConnector",
    "WazuhFimEvent",
    "WazuhNormalizedBundle",
    "WazuhPackageRecord",
    "WazuhProcessRecord",
    "WazuhVulnerabilityRecord",
    "map_wazuh_level_to_severity",
    "normalize_wazuh_alert",
]
