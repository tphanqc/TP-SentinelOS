"""Tests verifying all 6 signed Network Security skills: §5.2 manifest, eval gate & sandbox."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from core.schemas.actions import BlastRadiusMetadata, ProposedAction
from core.storage.asset_inventory import AssetInventory, AssetRecord
from core.storage.evidence_store import EvidenceStore
from integrations.firewalls import SimulatedFirewall
from security.audit.ledger import AuditLedger
from security.trust_engine.decisions import AuthorizationContext, TrustDecision
from security.trust_engine.gateway import TrustEngine
from skills.framework import (
    DEV_PUBLISHER_KEY_ID,
    SandboxedSkillRunner,
    SkillRegistry,
    build_dev_publisher_keyring,
)
from skills.network_analysis import (
    NETWORK_SECURITY_SKILL_NAMES,
    network_security_skill_dirs,
)


async def _authorize_network_skill(
    trust_engine: TrustEngine,
    *,
    inv_id: UUID,
    permission: str,
    target_resource: str,
    parameters: dict[str, Any],
) -> tuple[ProposedAction, TrustDecision]:
    token, _ = trust_engine.identity_service.issue_token(
        agent_id="agent:specialist:network_security",
        agent_category="specialist",
        investigation_id=inv_id,
        task_id="net-skill-eval",
        scopes=(permission,),
        resource_scope=(target_resource,),
    )
    action = ProposedAction(
        investigation_id=inv_id,
        proposed_by="agent:specialist:network_security",
        tool_id=permission,
        mode="read_only",
        target_resource=target_resource,
        environment="lab",
        parameters=parameters,
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        justification=f"Execute read-only network security skill with {permission}",
    )
    decision = await trust_engine.authorize_action(
        agent_token=token,
        action=action,
        context=AuthorizationContext(
            task_type="investigation",
            trace_id="trace-net-skills",
        ),
    )
    return action, decision


@pytest.mark.unit
@pytest.mark.asyncio
async def test_all_six_signed_network_security_skills_register_and_run_in_sandbox(
    tmp_path: Path,
) -> None:
    """Install all 6 signed Network Security skills under prod profile and run them sandboxed."""
    keyring = build_dev_publisher_keyring()
    audit = AuditLedger()
    evidence = EvidenceStore()
    inventory = AssetInventory()
    inventory.upsert(
        AssetRecord(
            asset_id="fw-lab-01",
            kind="firewall",
            name="Lab Firewall",
            environment="lab",
            criticality_score=25,
            data_classification="public",
            owner="netsec",
        )
    )
    trust_engine = TrustEngine(asset_inventory=inventory, audit_ledger=audit)

    registry = SkillRegistry(
        keyring=keyring,
        env="prod",
        platform_version="0.1.0",
        install_root=tmp_path / "installed_skills",
        audit_ledger=audit,
    )

    skill_dirs = network_security_skill_dirs()
    assert tuple(skill_dirs.keys()) == NETWORK_SECURITY_SKILL_NAMES
    assert len(skill_dirs) == 6

    installed = {}
    for name, pkg_dir in skill_dirs.items():
        rec = await registry.install(pkg_dir, trace_id=f"install-{name}")
        assert rec.active is True
        assert rec.manifest.name == name
        assert rec.manifest.category == "network_security"
        assert rec.manifest.evaluation.required is True
        assert rec.provenance.valid is True
        assert rec.provenance.signed is True
        assert rec.provenance.key_id == DEV_PUBLISHER_KEY_ID
        assert rec.evaluation_report.passed is True
        assert rec.evaluation_report.tests_run >= 2
        installed[name] = rec

    # Verify exact §5.2 reference manifest contract on `network_flow_analysis`
    nfa_manifest = installed["network_flow_analysis"].manifest
    assert [inp.name for inp in nfa_manifest.inputs[:3]] == [
        "source_ip",
        "destination_ip",
        "time_range",
    ]
    assert nfa_manifest.outputs == ("findings", "evidence", "confidence", "recommendations")
    assert nfa_manifest.permissions == ("network.flow.read",)
    assert nfa_manifest.execution.mode == "read_only"
    assert nfa_manifest.execution.timeout_seconds == 30
    assert nfa_manifest.security.risk_level == "low"
    assert nfa_manifest.security.requires_approval is False

    # Feed real SimulatedFirewall baseline rules into firewall_inspection
    sim_fw = SimulatedFirewall(firewall_id="fw-lab-01")
    fw_rules_dicts = [r.model_dump(mode="json") for r in sim_fw.list_rules()]

    runner = SandboxedSkillRunner(
        trust_engine=trust_engine,
        evidence_store=evidence,
    )
    inv_id = uuid4()

    invocations: list[tuple[str, dict[str, Any]]] = [
        (
            "network_flow_analysis",
            {
                "source_ip": "10.10.20.15",
                "destination_ip": "198.51.100.77",
                "time_range": "15m",
            },
        ),
        (
            "firewall_inspection",
            {
                "firewall_id": "fw-lab-01",
                "rules": fw_rules_dicts,
                "target_ip": "198.51.100.77",
                "target_port": 443,
            },
        ),
        (
            "dns_analysis",
            {
                "source_ip": "10.10.20.15",
                "dns_logs": [
                    {
                        "orig_h": "10.10.20.15",
                        "query": "a9f4c7e2b8d1x6q3m0z5k9p2v7r4w1n8j6h.tunnel.bad.example",
                        "rcode_name": "NOERROR",
                        "answers": ["198.51.100.77"],
                    }
                ],
            },
        ),
        (
            "packet_metadata_analysis",
            {
                "source_ip": "10.10.20.15",
                "destination_ip": "198.51.100.77",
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
            },
        ),
        (
            "routing_analysis",
            {
                "device_id": "cisco-edge-01",
                "expected_default_nexthop": "198.51.100.1",
                "routes": [
                    {
                        "destination_cidr": "0.0.0.0/0",
                        "next_hop": "203.0.113.99",
                        "interface": "outside",
                        "protocol": "static",
                    }
                ],
            },
        ),
        (
            "network_topology_discovery",
            {
                "environment": "lab",
                "topologies": [
                    {
                        "device_id": "fw-lab-01",
                        "segments": [
                            {
                                "segment_key": z.zone_id,
                                "cidr": z.cidrs[0],
                                "exposure_level": z.exposure_level,
                            }
                            for z in sim_fw.list_zones()
                        ],
                    }
                ],
                "connections": [
                    {"src_host": "prod-web-01", "dst_host": "prod-db-01"},
                    {"src_host": "prod-web-01", "dst_host": "prod-dc-01"},
                ],
            },
        ),
    ]

    for skill_name, skill_inputs in invocations:
        rec = installed[skill_name]
        perm = rec.manifest.permissions[0]
        action, decision = await _authorize_network_skill(
            trust_engine,
            inv_id=inv_id,
            permission=perm,
            target_resource="device:fw-lab-01",
            parameters=skill_inputs,
        )
        assert decision.is_authorized is True

        exec_result = await runner.execute(
            manifest=rec.manifest,
            skill_dir=rec.install_path,
            inputs=skill_inputs,
            trust_decision=decision,
            action=action,
            trace_id=f"exec-{skill_name}",
        )
        assert exec_result.skill_name == skill_name
        assert exec_result.evidence_digest is not None
        assert evidence.exists(exec_result.evidence_digest)
        assert len(exec_result.output["findings"]) == 1

        finding = exec_result.output["findings"][0]
        if skill_name == "network_flow_analysis":
            assert finding["is_beaconing"] is True
            assert finding["verdict"] == "malicious"
        elif skill_name == "firewall_inspection":
            assert finding["target_verdict"] == "allowed"
            assert finding["risk_posture"] == "healthy"
        elif skill_name == "dns_analysis":
            assert finding["verdict"] == "malicious"
        elif skill_name == "packet_metadata_analysis":
            assert finding["verdict"] == "malicious"
            assert len(finding["matched_ja3"]) == 1
        elif skill_name == "routing_analysis":
            assert finding["verdict"] == "critical"
        elif skill_name == "network_topology_discovery":
            assert finding["firewall_count"] == 1
            assert finding["segment_count"] == 3
            assert finding["lateral_pivot_hosts"] == ["prod-web-01"]
