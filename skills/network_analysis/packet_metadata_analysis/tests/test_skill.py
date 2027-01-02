"""Sandboxed install-time evaluation suite for `packet_metadata_analysis`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestPacketMetadataAnalysisSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_matches_cobalt_strike_ja3_and_suricata_alert(self) -> None:
        out = handler.run(
            {
                "source_ip": "10.10.20.15",
                "eve_records": [
                    {
                        "src_ip": "10.10.20.15",
                        "dest_ip": "198.51.100.77",
                        "dest_port": 443,
                        "alert": {"severity": 1, "signature": "ET MALWARE Cobalt Strike C2"},
                        "tls": {
                            "sni": "c2.evil.example",
                            "ja3": {"hash": "72a589da586844d7f0818ce684948eea"},
                        },
                    }
                ],
            }
        )
        finding = out["findings"][0]
        self.assertEqual(finding["verdict"], "malicious")
        self.assertEqual(len(finding["matched_ja3"]), 1)
        self.assertIn("c2.evil.example", finding["observed_snis"])

    def test_clean_tls_metadata_benign(self) -> None:
        out = handler.run(
            {
                "eve_records": [
                    {
                        "src_ip": "10.10.20.15",
                        "dest_ip": "192.0.2.50",
                        "dest_port": 443,
                        "tls": {"sni": "cdn.example.org", "ja3": {"hash": "111122223333"}},
                    }
                ]
            }
        )
        self.assertEqual(out["findings"][0]["verdict"], "benign")
