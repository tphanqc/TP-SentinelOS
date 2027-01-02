"""Sandboxed install-time evaluation suite for `network_flow_analysis`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestNetworkFlowAnalysisSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_periodic_beaconing_detected_on_default_lab_flows(self) -> None:
        out = handler.run(
            {
                "source_ip": "10.10.20.15",
                "destination_ip": "198.51.100.77",
                "time_range": "15m",
            }
        )
        finding = out["findings"][0]
        self.assertTrue(finding["is_beaconing"])
        self.assertEqual(finding["verdict"], "malicious")
        self.assertGreater(finding["periodicity_score"], 0.90)

    def test_exfiltration_byte_ratio_detected(self) -> None:
        out = handler.run(
            {
                "source_ip": "10.10.20.15",
                "destination_ip": "203.0.113.88",
                "time_range": "1h",
                "flows": [
                    {
                        "ts": 100.0,
                        "orig_h": "10.10.20.15",
                        "resp_h": "203.0.113.88",
                        "resp_p": 8443,
                        "orig_bytes": 5_000_000,
                        "resp_bytes": 100_000,
                    }
                ],
            }
        )
        finding = out["findings"][0]
        self.assertTrue(finding["is_exfiltration"])
        self.assertEqual(finding["verdict"], "malicious")
