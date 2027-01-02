"""Sandboxed install-time evaluation suite for `firewall_inspection`."""

from __future__ import annotations

import unittest

try:
    from .. import handler
except ImportError:  # pragma: no cover - isolated skill sandbox execution
    import handler  # type: ignore[import-not-found,no-redef]


class TestFirewallInspectionSkill(unittest.TestCase):
    """Automated evaluation tests executed during skill installation."""

    def test_detects_exposed_ssh_and_target_allowed(self) -> None:
        out = handler.run(
            {
                "firewall_id": "fw-lab-01",
                "target_ip": "198.51.100.77",
                "target_port": 443,
                "rules": [
                    {
                        "rule_id": "allow-ssh-any",
                        "priority": 10,
                        "action": "allow",
                        "src_cidr": "0.0.0.0/0",
                        "dst_cidr": "10.10.20.0/24",
                        "dst_port": 22,
                        "proto": "tcp",
                    },
                    {
                        "rule_id": "allow-https-out",
                        "priority": 100,
                        "action": "allow",
                        "src_cidr": "10.0.0.0/8",
                        "dst_cidr": "0.0.0.0/0",
                        "dst_port": 443,
                        "proto": "tcp",
                    },
                ],
            }
        )
        finding = out["findings"][0]
        self.assertEqual(finding["risk_posture"], "high")
        self.assertIn("allow-ssh-any", finding["exposed_admin_port_rules"])
        self.assertEqual(finding["target_verdict"], "allowed")

    def test_healthy_block_rule_blocks_target(self) -> None:
        out = handler.run(
            {
                "firewall_id": "fw-lab-01",
                "target_ip": "198.51.100.77",
                "target_port": 443,
                "rules": [
                    {
                        "rule_id": "block-c2",
                        "priority": 50,
                        "action": "drop",
                        "src_cidr": "10.0.0.0/8",
                        "dst_cidr": "198.51.100.77/32",
                        "dst_port": 443,
                        "proto": "tcp",
                    }
                ],
            }
        )
        finding = out["findings"][0]
        self.assertEqual(finding["risk_posture"], "healthy")
        self.assertEqual(finding["target_verdict"], "blocked")
