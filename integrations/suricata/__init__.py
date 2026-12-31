"""Suricata IDS EVE JSON connector and normalizer."""

from integrations.suricata.ingestor import SuricataConnector
from integrations.suricata.normalizer import (
    FiveTuple,
    SuricataEveType,
    SuricataNormalizedBundle,
    is_internal_ip,
    map_suricata_severity,
    normalize_eve_record,
    resolve_device_node_for_ip,
)

__all__ = [
    "FiveTuple",
    "SuricataConnector",
    "SuricataEveType",
    "SuricataNormalizedBundle",
    "is_internal_ip",
    "map_suricata_severity",
    "normalize_eve_record",
    "resolve_device_node_for_ip",
]
