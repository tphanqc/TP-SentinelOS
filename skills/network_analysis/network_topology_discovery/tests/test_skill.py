"""Sandboxed install-time evaluation suite for `network_topology_discovery`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestNetworkTopologyDiscoverySkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_maps_segments_and_identifies_lateral_pivots(self) -> None:
        out = handler.run(
            {
                "environment": "prod",
                "topologies": [
                    {
                        "device_id": "cisco-edge-01",
                        "segments": [
                            {
                                "segment_key": "corp-inside",
                                "cidr": "10.10.20.0/24",
                                "exposure_level": "internal",
                            },
                            {
                                "segment_key": "dmz",
                                "cidr": "172.16.10.0/24",
                                "exposure_level": "dmz",
                            },
                        ],
                    }
                ],
                "connections": [
                    {"src_host": "prod-web-01", "dst_host": "prod-db-01"},
                    {"src_host": "prod-web-01", "dst_host": "prod-dc-01"},
                ],
            }
        )
        finding = out["findings"][0]
        self.assertEqual(finding["firewall_count"], 1)
        self.assertEqual(finding["segment_count"], 2)
        self.assertEqual(finding["lateral_pivot_hosts"], ["prod-web-01"])

    def test_flags_unprotected_segment(self) -> None:
        out = handler.run(
            {
                "topologies": [
                    {
                        "segments": [
                            {
                                "segment_key": "shadow-subnet",
                                "cidr": "10.99.0.0/24",
                                "exposure_level": "internal",
                            }
                        ]
                    }
                ]
            }
        )
        self.assertEqual(out["findings"][0]["unprotected_segments"], ["shadow-subnet"])
