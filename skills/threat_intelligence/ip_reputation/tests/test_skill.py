"""Sandboxed install-time evaluation suite for `ip_reputation`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestIpReputationSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_malicious_external_ip_high_risk(self) -> None:
        out = handler.run({"ip_address": "198.51.100.77"})
        finding = out["findings"][0]
        self.assertEqual(finding["verdict"], "malicious")
        self.assertEqual(finding["risk_tier"], "high")
        self.assertFalse(finding["is_internal"])
        self.assertGreaterEqual(finding["reputation_score"], 90.0)

    def test_internal_rfc1918_ip_classified_safely(self) -> None:
        out = handler.run({"ip_address": "10.10.20.15"})
        finding = out["findings"][0]
        self.assertTrue(finding["is_internal"])
        self.assertEqual(finding["verdict"], "internal")
        self.assertEqual(finding["risk_tier"], "low")
