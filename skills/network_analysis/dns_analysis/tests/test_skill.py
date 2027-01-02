"""Sandboxed install-time evaluation suite for `dns_analysis`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestDnsAnalysisSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_detects_dns_tunneling_and_nxdomain_dga_burst(self) -> None:
        logs = [
            {
                "orig_h": "10.10.20.15",
                "query": "a9f4c7e2b8d1x6q3m0z5k9p2v7r4w1n8j6h.tunnel.bad.example",
                "rcode_name": "NOERROR",
                "answers": ["198.51.100.77"],
                "ttls": [30.0],
            },
            *[
                {
                    "orig_h": "10.10.20.15",
                    "query": f"dga-rand-{i}.example",
                    "rcode_name": "NXDOMAIN",
                    "answers": [],
                }
                for i in range(6)
            ],
        ]
        out = handler.run({"source_ip": "10.10.20.15", "dns_logs": logs})
        finding = out["findings"][0]
        self.assertTrue(finding["dga_burst_detected"])
        self.assertEqual(len(finding["tunneling_queries"]), 1)
        self.assertEqual(finding["verdict"], "malicious")

    def test_benign_dns_queries_clean(self) -> None:
        out = handler.run(
            {
                "dns_logs": [
                    {
                        "orig_h": "10.10.20.15",
                        "query": "updates.ubuntu.com",
                        "rcode_name": "NOERROR",
                        "answers": ["192.0.2.50"],
                        "ttls": [300.0],
                    }
                ]
            }
        )
        self.assertEqual(out["findings"][0]["verdict"], "benign")
