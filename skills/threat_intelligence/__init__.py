"""Built-in Threat Intelligence security skills pack."""

from __future__ import annotations

from pathlib import Path

THREAT_INTEL_SKILL_NAMES: tuple[str, ...] = (
    "ioc_lookup",
    "ip_reputation",
    "domain_analysis",
    "cve_lookup",
    "threat_actor_enrichment",
)


def threat_intel_skill_dirs() -> dict[str, Path]:
    """Return a mapping of built-in Threat Intelligence skill names to package directories."""
    root = Path(__file__).resolve().parent
    return {name: root / name for name in THREAT_INTEL_SKILL_NAMES}


__all__ = ["THREAT_INTEL_SKILL_NAMES", "threat_intel_skill_dirs"]
