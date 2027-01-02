"""Sandboxed install-time evaluation suite for `routing_analysis`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestRoutingAnalysisSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_detects_default_route_hijack_and_rfc1918_leak(self) -> None:
        out = handler.run(
            {
                "device_id": "cisco-edge-01",
                "expected_default_nexthop": "198.51.100.1",
                "routes": [
                    {
                        "destination_cidr": "0.0.0.0/0",
                        "next_hop": "203.0.113.99",
                        "interface": "outside",
                        "protocol": "static",
                    },
                    {
                        "destination_cidr": "10.10.30.0/24",
                        "next_hop": "198.51.100.1",
                        "interface": "outside",
                        "protocol": "static",
                    },
                ],
            }
        )
        finding = out["findings"][0]
        self.assertEqual(finding["verdict"], "critical")
        self.assertIn("203.0.113.99", finding["unexpected_default_nexthops"])
        self.assertEqual(len(finding["rfc1918_external_leaks"]), 1)

    def test_expected_routes_healthy(self) -> None:
        out = handler.run(
            {
                "device_id": "cisco-edge-01",
                "expected_default_nexthop": "198.51.100.1",
                "routes": [
                    {
                        "destination_cidr": "0.0.0.0/0",
                        "next_hop": "198.51.100.1",
                        "interface": "outside",
                        "protocol": "static",
                    }
                ],
            }
        )
        self.assertEqual(out["findings"][0]["verdict"], "healthy")
