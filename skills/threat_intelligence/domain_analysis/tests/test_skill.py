"""Sandboxed install-time evaluation suite for `domain_analysis`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestDomainAnalysisSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_known_c2_domain_flagged_malicious(self) -> None:
        out = handler.run({"domain": "c2.evil.example"})
        finding = out["findings"][0]
        self.assertEqual(finding["verdict"], "malicious")
        self.assertGreaterEqual(finding["risk_score"], 90.0)

    def test_high_entropy_dga_and_punycode_flagged(self) -> None:
        out = handler.run({"domain": "xn--a8f3k9q2z7x4m1p6v5b0c.top"})
        finding = out["findings"][0]
        self.assertIn("punycode_idn_homograph_risk", finding["signals"])
        self.assertIn("high_entropy_dga_candidate", finding["signals"])
        self.assertEqual(finding["verdict"], "malicious")
