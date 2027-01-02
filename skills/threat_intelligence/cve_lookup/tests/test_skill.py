"""Sandboxed install-time evaluation suite for `cve_lookup`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestCveLookupSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_kev_critical_cve_emergency_urgency(self) -> None:
        out = handler.run({"cve_id": "cve-2025-4321", "asset_criticality": 90})
        finding = out["findings"][0]
        self.assertEqual(finding["cve_id"], "CVE-2025-4321")
        self.assertEqual(finding["severity"], "critical")
        self.assertTrue(finding["kev_listed"])
        self.assertEqual(finding["remediation_urgency"], "emergency")

    def test_unknown_cve_returns_unmatched(self) -> None:
        out = handler.run({"cve_id": "CVE-2025-99999"})
        finding = out["findings"][0]
        self.assertFalse(finding["matched"])
        self.assertEqual(finding["remediation_urgency"], "unknown")
