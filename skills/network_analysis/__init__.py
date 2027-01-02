"""Built-in Network Security skills pack."""

from __future__ import annotations

from pathlib import Path

NETWORK_SECURITY_SKILL_NAMES: tuple[str, ...] = (
    "network_flow_analysis",
    "firewall_inspection",
    "dns_analysis",
    "packet_metadata_analysis",
    "routing_analysis",
    "network_topology_discovery",
)


def network_security_skill_dirs() -> dict[str, Path]:
    """Return a mapping of built-in Network Security skill names to package directories."""
    root = Path(__file__).resolve().parent
    return {name: root / name for name in NETWORK_SECURITY_SKILL_NAMES}


__all__ = ["NETWORK_SECURITY_SKILL_NAMES", "network_security_skill_dirs"]
