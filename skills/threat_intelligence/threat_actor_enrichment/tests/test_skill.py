"""Sandboxed install-time evaluation suite for `threat_actor_enrichment`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestThreatActorEnrichmentSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_campaign_alias_lookup_and_ioc_overlap(self) -> None:
        out = handler.run(
            {
                "actor_or_campaign": "Operation Midnight Beacon",
                "observed_indicators": ["198.51.100.77", "c2.evil.example"],
            }
        )
        finding = out["findings"][0]
        self.assertTrue(finding["matched"])
        self.assertEqual(finding["canonical_name"], "APT-Midnight")
        self.assertIn("T1071.001", finding["mitre_techniques"])
        self.assertEqual(
            finding["overlapping_indicators"], ["198.51.100.77", "c2.evil.example"]
        )
        self.assertGreaterEqual(out["confidence"], 0.94)

    def test_unknown_actor_unmatched(self) -> None:
        out = handler.run({"actor_or_campaign": "Unknown-Group-999"})
        finding = out["findings"][0]
        self.assertFalse(finding["matched"])
