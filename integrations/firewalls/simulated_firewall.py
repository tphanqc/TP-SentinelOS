"""Deterministic stateful SimulatedFirewall for safe lab remediation and verification.

Architectural invariants:
- Strict read/write separation: inspection, staging, and synthetic packet verification
  (`list_rules`, `stage_block_rule`, `simulate_packet`, `verify_flow_blocked`) are
  strictly read-only; state mutations (`add_block_rule`, `remove_rule`,
  `restore_snapshot`) require `capabilities.can_write=True` AND a valid, non-expired,
  single-use AgentTrust `ExecutionGrant` bound to this firewall resource.
- Permanently prohibited operations (`disable_firewall`, `allow-any-any`) are hard-blocked
  unconditionally, even if a caller passes a grant.
- Every configuration revision is snapshotted with a canonical SHA-256 hash and archived
  in `EvidenceStore` so rollback restores exact byte-for-byte policy parity.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from core.configuration.telemetry import TelemetryRuntime, current_trace_id
from core.schemas.actions import ActionEnvironment, ExecutionGrant, ProposedAction
from core.schemas.evidence import compute_sha256
from core.storage.evidence_store import EvidenceStore
from integrations.base.connector import (
    BaseIntegrationConnector,
    ConnectorCapabilities,
    ConnectorCapabilityError,
    ConnectorConfig,
    ConnectorHealth,
)
from integrations.firewalls.base import (
    ActiveConnection,
    FirewallAction,
    FirewallAuthorizationError,
    FirewallMutationResult,
    FirewallProhibitedOperationError,
    FirewallProtocol,
    FirewallRule,
    FirewallRuleNotFoundError,
    FirewallSnapshot,
    FirewallSnapshotNotFoundError,
    FirewallZone,
    FlowVerificationResult,
    PacketEvaluationResult,
    StagedRuleChange,
    normalize_cidr,
)
from intelligence.knowledge_graph.ontology import (
    DeviceNode,
    EdgeType,
    GraphEdge,
    NetworkSegmentNode,
    NodeLabel,
)
from intelligence.knowledge_graph.service import KnowledgeGraphService
from security.approval.models import GrantVerificationError
from security.approval.service import ApprovalService
from security.audit.ledger import AuditEventType, AuditLedger

_BLOCK_TOOL_IDS: frozenset[str] = frozenset(
    {
        "firewall.apply_block_rule",
        "firewall.block_ip",
        "firewall.add_block_rule",
        "firewall.block_cidr",
    }
)
_REMOVE_TOOL_IDS: frozenset[str] = frozenset(
    {
        "firewall.remove_rule",
        "firewall.unblock_ip",
        "firewall.delete_rule",
    }
)
_ROLLBACK_TOOL_IDS: frozenset[str] = frozenset(
    {
        "firewall.restore_snapshot",
        "firewall.rollback",
        "firewall.rollback_rule",
    }
)


def default_lab_zones(environment: ActionEnvironment = "lab") -> tuple[FirewallZone, ...]:
    """Return canonical starter zones for the TP-SentinelOS lab firewall."""
    return (
        FirewallZone(
            zone_id="corp-internal",
            name="Corporate Internal LAN",
            cidrs=("10.0.0.0/8", "192.168.0.0/16"),
            vlan_id=100,
            exposure_level="internal",
            environment=environment,
        ),
        FirewallZone(
            zone_id="dmz",
            name="DMZ Segment",
            cidrs=("172.16.0.0/12",),
            vlan_id=200,
            exposure_level="dmz",
            environment=environment,
        ),
        FirewallZone(
            zone_id="external",
            name="External Untrusted Network",
            cidrs=("0.0.0.0/0",),
            exposure_level="internet_facing",
            environment=environment,
        ),
    )


def default_lab_rules() -> tuple[FirewallRule, ...]:
    """Return baseline ordered lab ACL rules (standard egress allowed; default implicit deny)."""
    return (
        FirewallRule(
            rule_id="base-allow-egress-https",
            priority=5000,
            action="allow",
            src_cidr="10.0.0.0/8",
            dst_cidr="0.0.0.0/0",
            dst_port=443,
            proto="tcp",
            src_zone="corp-internal",
            dst_zone="external",
            description="Baseline allow outbound HTTPS from corporate internal LAN",
            created_by="system:baseline",
        ),
        FirewallRule(
            rule_id="base-allow-egress-http",
            priority=5010,
            action="allow",
            src_cidr="10.0.0.0/8",
            dst_cidr="0.0.0.0/0",
            dst_port=80,
            proto="tcp",
            src_zone="corp-internal",
            dst_zone="external",
            description="Baseline allow outbound HTTP from corporate internal LAN",
            created_by="system:baseline",
        ),
        FirewallRule(
            rule_id="base-allow-egress-dns",
            priority=5020,
            action="allow",
            src_cidr="10.0.0.0/8",
            dst_cidr="0.0.0.0/0",
            dst_port=53,
            proto="udp",
            src_zone="corp-internal",
            dst_zone="external",
            description="Baseline allow outbound DNS from corporate internal LAN",
            created_by="system:baseline",
        ),
        FirewallRule(
            rule_id="base-allow-internal-lan",
            priority=5100,
            action="allow",
            src_cidr="10.0.0.0/8",
            dst_cidr="10.0.0.0/8",
            proto="any",
            src_zone="corp-internal",
            dst_zone="corp-internal",
            description="Baseline allow internal east-west traffic within corporate LAN",
            created_by="system:baseline",
        ),
    )


def _compute_config_hash(
    rules: Sequence[FirewallRule],
    zones: Sequence[FirewallZone],
) -> str:
    """Compute a deterministic SHA-256 hash over ordered ACL rules and zones."""
    ordered_rules = sorted(rules, key=lambda r: (r.priority, r.rule_id))
    ordered_zones = sorted(zones, key=lambda z: z.zone_id)
    payload = {
        "rules": [
            {
                "rule_id": r.rule_id,
                "priority": r.priority,
                "action": r.action,
                "src_cidr": r.src_cidr,
                "dst_cidr": r.dst_cidr,
                "dst_port": r.dst_port,
                "dst_port_range": list(r.dst_port_range) if r.dst_port_range else None,
                "proto": r.proto,
                "src_zone": r.src_zone,
                "dst_zone": r.dst_zone,
                "enabled": r.enabled,
            }
            for r in ordered_rules
        ],
        "zones": [z.model_dump(mode="json") for z in ordered_zones],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return compute_sha256(raw)


class SimulatedFirewall(BaseIntegrationConnector):
    """Stateful, snapshot-reversible lab firewall enforcing AgentTrust `ExecutionGrant` writes."""

    def __init__(
        self,
        *,
        firewall_id: str = "fw-lab-01",
        target_resource: str | None = None,
        environment: ActionEnvironment = "lab",
        can_write: bool = True,
        initial_rules: Sequence[FirewallRule] | None = None,
        zones: Sequence[FirewallZone] | None = None,
        default_action: Literal["deny", "drop"] = "deny",
        approval_service: ApprovalService | None = None,
        evidence_store: EvidenceStore | None = None,
        audit_ledger: AuditLedger | None = None,
        knowledge_graph: KnowledgeGraphService | None = None,
        telemetry: TelemetryRuntime | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        config = ConnectorConfig(
            connector_id=firewall_id,
            integration_type="simulated_firewall",
            base_url=f"https://{firewall_id}.local",
            capabilities=ConnectorCapabilities(can_read=True, can_write=can_write),
        )
        super().__init__(
            config,
            evidence_store=evidence_store,
            telemetry=telemetry,
            clock=clock,
        )
        self._firewall_id = firewall_id
        self._target_resource = target_resource or f"device:{firewall_id}"
        self._environment: ActionEnvironment = environment
        self._default_action: Literal["deny", "drop"] = default_action
        self._approval_service = approval_service
        self._audit_ledger = audit_ledger
        self._kg = knowledge_graph

        self._zones: dict[str, FirewallZone] = {
            z.zone_id: z for z in (zones if zones is not None else default_lab_zones(environment))
        }
        seed_rules = initial_rules if initial_rules is not None else default_lab_rules()
        self._rules: dict[str, FirewallRule] = {r.rule_id: r for r in seed_rules}
        self._connections: dict[str, ActiveConnection] = {}
        self._consumed_nonces: set[str] = set()

        self._revision = 0
        self._snapshots: dict[str, FirewallSnapshot] = {}
        self._snapshot_order: list[str] = []
        self._latest_snapshot_id = self._capture_snapshot(reason="initial_baseline").snapshot_id

    @property
    def firewall_id(self) -> str:
        """Return the logical firewall identifier."""
        return self._firewall_id

    @property
    def target_resource(self) -> str:
        """Return the canonical resource ID bound into `ExecutionGrant.target_resource`."""
        return self._target_resource

    @property
    def revision(self) -> int:
        """Return the current monotonically increasing configuration revision number."""
        return self._revision

    @property
    def latest_snapshot_id(self) -> str:
        """Return the snapshot ID corresponding to the active configuration."""
        return self._latest_snapshot_id

    @property
    def config_sha256(self) -> str:
        """Return the deterministic SHA-256 hash of the active ruleset and zones."""
        return _compute_config_hash(list(self._rules.values()), list(self._zones.values()))

    # ------------------------------------------------------------------
    # Internal Helpers: Zone Resolution, Snapshots, Grant Verification
    # ------------------------------------------------------------------

    def _resolve_zone(self, ip_str: str) -> str | None:
        """Resolve an IP address to its most specific matching security zone."""
        addr = ipaddress.ip_address(ip_str.strip())
        best_zone: str | None = None
        best_prefix = -1
        for zone in self._zones.values():
            for cidr in zone.cidrs:
                net = ipaddress.ip_network(cidr, strict=False)
                if addr.version == net.version and addr in net and net.prefixlen > best_prefix:
                    best_prefix = net.prefixlen
                    best_zone = zone.zone_id
        return best_zone

    def _capture_snapshot(
        self,
        *,
        reason: str,
        investigation_id: UUID | None = None,
    ) -> FirewallSnapshot:
        ordered_rules = tuple(sorted(self._rules.values(), key=lambda r: (r.priority, r.rule_id)))
        ordered_zones = tuple(sorted(self._zones.values(), key=lambda z: z.zone_id))
        cfg_hash = _compute_config_hash(ordered_rules, ordered_zones)
        snap_id = f"{self._firewall_id}-rev-{self._revision}"
        digest, _rec = self.archive_evidence(
            {
                "snapshot_id": snap_id,
                "revision": self._revision,
                "firewall_id": self._firewall_id,
                "config_sha256": cfg_hash,
                "reason": reason,
                "rules": [r.model_dump(mode="json") for r in ordered_rules],
                "zones": [z.model_dump(mode="json") for z in ordered_zones],
            },
            operation="snapshot",
            investigation_id=investigation_id,
            metadata={"snapshot_id": snap_id, "revision": self._revision},
        )
        snap = FirewallSnapshot(
            snapshot_id=snap_id,
            revision=self._revision,
            firewall_id=self._firewall_id,
            rules=ordered_rules,
            zones=ordered_zones,
            config_sha256=cfg_hash,
            reason=reason,
            evidence_digest=digest,
        )
        self._snapshots[snap_id] = snap
        self._snapshot_order.append(snap_id)
        self._latest_snapshot_id = snap_id
        return snap

    async def _verify_write_grant(
        self,
        *,
        operation: str,
        allowed_tools: frozenset[str],
        grant: ExecutionGrant | None,
        proposed_action: ProposedAction | None = None,
        now: datetime | None = None,
    ) -> ExecutionGrant:
        """Enforce capability flags, target binding, tool binding, and single-use grant."""
        try:
            self.enforce_capability(mode="write", operation=operation, grant=grant, now=now)
        except ConnectorCapabilityError as exc:
            raise FirewallAuthorizationError(str(exc)) from exc

        assert grant is not None

        valid_targets = {self._target_resource, self._firewall_id}
        if grant.target_resource not in valid_targets:
            msg = (
                f"ExecutionGrant target_resource {grant.target_resource!r} does not match "
                f"firewall {self._target_resource!r}"
            )
            raise FirewallAuthorizationError(msg)

        if grant.tool_id not in allowed_tools:
            msg = (
                f"ExecutionGrant tool_id {grant.tool_id!r} is not permitted for "
                f"firewall operation {operation!r}"
            )
            raise FirewallAuthorizationError(msg)

        if self._approval_service is not None and proposed_action is not None:
            try:
                await self._approval_service.verify_and_consume_grant(
                    grant,
                    proposed_action,
                    now=now,
                )
            except GrantVerificationError as exc:
                raise FirewallAuthorizationError(str(exc)) from exc
        else:
            if grant.nonce in self._consumed_nonces:
                msg = f"ExecutionGrant nonce replay detected for grant {grant.grant_id}"
                raise FirewallAuthorizationError(msg)
            self._consumed_nonces.add(grant.nonce)

        return grant

    async def _record_audit(
        self,
        *,
        event_type: AuditEventType,
        actor_id: str,
        operation: str,
        decision: str,
        investigation_id: UUID | None,
        payload: dict[str, Any],
    ) -> None:
        if self._audit_ledger is None:
            return
        await self._audit_ledger.append(
            event_type=event_type,
            actor=actor_id,
            trace_id=current_trace_id() or "unknown",
            decision=decision,
            investigation_id=investigation_id,
            details={
                "action": f"firewall.{operation}",
                "target_resource": self._target_resource,
                **payload,
            },
        )

    # ------------------------------------------------------------------
    # Read-Only Operations (Inspection, Staging, Synthetic Verification)
    # ------------------------------------------------------------------

    async def health_check(self) -> ConnectorHealth:
        """Read-only: return firewall health and current revision."""
        base = await super().health_check()
        return ConnectorHealth(
            connector_id=self.connector_id,
            integration_type=self.integration_type,
            status=base.status,
            circuit_state=base.circuit_state,
            consecutive_failures=base.consecutive_failures,
            detail=(
                f"SimulatedFirewall {self._firewall_id} active "
                f"(rev={self._revision}, rules={len(self._rules)})"
            ),
        )

    def list_rules(self) -> tuple[FirewallRule, ...]:
        """Read-only: return all ACL rules in deterministic evaluation order."""
        self.enforce_capability(mode="read", operation="list_rules")
        return tuple(sorted(self._rules.values(), key=lambda r: (r.priority, r.rule_id)))

    def list_zones(self) -> tuple[FirewallZone, ...]:
        """Read-only: return configured security zones / network segments."""
        self.enforce_capability(mode="read", operation="list_zones")
        return tuple(sorted(self._zones.values(), key=lambda z: z.zone_id))

    def list_snapshots(self) -> tuple[FirewallSnapshot, ...]:
        """Read-only: return immutable configuration snapshots in chronological order."""
        self.enforce_capability(mode="read", operation="list_snapshots")
        return tuple(self._snapshots[sid] for sid in self._snapshot_order)

    def get_snapshot(self, snapshot_id: str) -> FirewallSnapshot:
        """Read-only: retrieve a specific configuration snapshot by ID."""
        self.enforce_capability(mode="read", operation="get_snapshot")
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            msg = f"Firewall snapshot not found: {snapshot_id!r}"
            raise FirewallSnapshotNotFoundError(msg)
        return snap

    def register_active_connection(self, connection: ActiveConnection) -> ActiveConnection:
        """Lab simulation harness: seed an active stateful flow into the connection table."""
        self._connections[connection.connection_id] = connection
        return connection

    def list_active_connections(
        self,
        *,
        include_terminated: bool = False,
    ) -> tuple[ActiveConnection, ...]:
        """Read-only: inspect entries in the stateful firewall connection tracking table."""
        self.enforce_capability(mode="read", operation="list_active_connections")
        entries = [
            conn
            for conn in self._connections.values()
            if include_terminated or conn.state != "terminated"
        ]
        return tuple(sorted(entries, key=lambda c: c.connection_id))

    def simulate_packet(
        self,
        src: str,
        dst: str,
        port: int,
        proto: str = "tcp",
    ) -> PacketEvaluationResult:
        """Read-only: evaluate a synthetic packet against ordered ACL rules."""
        self.enforce_capability(mode="read", operation="simulate_packet")
        src_ip = str(ipaddress.ip_address(src.strip()))
        dst_ip = str(ipaddress.ip_address(dst.strip()))
        norm_proto = proto.strip().lower()
        src_zone = self._resolve_zone(src_ip)
        dst_zone = self._resolve_zone(dst_ip)

        for rule in self.list_rules():
            if rule.matches_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=port,
                proto=norm_proto,
                src_zone=src_zone,
                dst_zone=dst_zone,
            ):
                verdict: Literal["allowed", "blocked"] = (
                    "allowed" if rule.action == "allow" else "blocked"
                )
                return PacketEvaluationResult(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=port,
                    proto=norm_proto,
                    src_zone=src_zone,
                    dst_zone=dst_zone,
                    verdict=verdict,
                    action=rule.action,
                    matched_rule_id=rule.rule_id,
                    matched_priority=rule.priority,
                    reason=f"Matched rule {rule.rule_id} (priority={rule.priority}, {rule.action})",
                )

        return PacketEvaluationResult(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=port,
            proto=norm_proto,
            src_zone=src_zone,
            dst_zone=dst_zone,
            verdict="blocked",
            action=self._default_action,
            matched_rule_id=None,
            matched_priority=None,
            reason=f"Implicit default policy ({self._default_action})",
        )

    def verify_flow_blocked(
        self,
        src: str,
        dst: str,
        port: int,
        proto: str = "tcp",
        *,
        investigation_id: UUID | None = None,
    ) -> FlowVerificationResult:
        """Read-only: verify synthetic packet drop AND zero remaining active sessions."""
        self.enforce_capability(mode="read", operation="verify_flow_blocked")
        eval_res = self.simulate_packet(src, dst, port, proto=proto)
        active_matches = [
            conn
            for conn in self.list_active_connections(include_terminated=False)
            if conn.src_ip == eval_res.src_ip
            and conn.dst_ip == eval_res.dst_ip
            and conn.dst_port == port
            and (conn.proto == eval_res.proto or eval_res.proto == "any")
        ]
        blocked = eval_res.verdict == "blocked" and len(active_matches) == 0
        digest, _rec = self.archive_evidence(
            {
                "firewall_id": self._firewall_id,
                "revision": self._revision,
                "blocked": blocked,
                "packet_evaluation": eval_res.model_dump(mode="json"),
                "remaining_active_connections": len(active_matches),
            },
            operation="verify_flow_blocked",
            investigation_id=investigation_id,
        )
        return FlowVerificationResult(
            src_ip=eval_res.src_ip,
            dst_ip=eval_res.dst_ip,
            dst_port=port,
            proto=eval_res.proto,
            blocked=blocked,
            packet_evaluation=eval_res,
            remaining_active_connections=len(active_matches),
            evidence_digest=digest,
        )

    def stage_block_rule(
        self,
        *,
        dst_cidr: str,
        src_cidr: str = "0.0.0.0/0",
        dst_port: int | None = None,
        proto: FirewallProtocol = "any",
        priority: int = 100,
        action: Literal["deny", "drop", "reject"] = "drop",
        description: str = "",
    ) -> StagedRuleChange:
        """Read-only dry-run: preview a block rule and identify matching live connections."""
        self.enforce_capability(mode="read", operation="stage_block_rule")
        candidate = FirewallRule(
            rule_id=f"staged-{uuid4().hex[:8]}",
            priority=priority,
            action=action,
            src_cidr=src_cidr,
            dst_cidr=dst_cidr,
            dst_port=dst_port,
            proto=proto,
            description=description,
            created_by="dry_run",
        )
        affected = [
            conn.connection_id
            for conn in self.list_active_connections(include_terminated=False)
            if candidate.matches_packet(
                src_ip=conn.src_ip,
                dst_ip=conn.dst_ip,
                dst_port=conn.dst_port,
                proto=conn.proto,
                src_zone=self._resolve_zone(conn.src_ip),
                dst_zone=self._resolve_zone(conn.dst_ip),
            )
        ]
        summary = (
            f"ADD priority={candidate.priority} {candidate.action.upper()} "
            f"{candidate.src_cidr} -> {candidate.dst_cidr}"
            f"{f':{candidate.dst_port}' if candidate.dst_port else ''} ({candidate.proto}); "
            f"terminates {len(affected)} active session(s)"
        )
        return StagedRuleChange(
            operation="add_block_rule",
            proposed_rule=candidate,
            affected_active_connections=tuple(affected),
            config_diff_summary=summary,
        )

    async def sync_topology_to_graph(
        self,
        *,
        investigation_id: UUID | None = None,
    ) -> tuple[int, int]:
        """Read-only: populate Firewall `Device` and `NetworkSegment -[PROTECTED_BY]-> Firewall`."""
        self.enforce_capability(mode="read", operation="sync_topology_to_graph")
        if self._kg is None:
            return 0, 0
        now = datetime.now(UTC)
        fw_node = DeviceNode(
            asset_id=self._firewall_id,
            hostname=self._firewall_id,
            os="SentinelOS-SimulatedFirewall",
            environment=self._environment,
            criticality=90,
        ).to_graph_node()
        await self._kg.upsert_node(fw_node)
        nodes_up = 1
        edges_up = 0
        snap = self.get_snapshot(self._latest_snapshot_id)
        for zone in self.list_zones():
            seg_node = NetworkSegmentNode(
                segment_key=zone.zone_id,
                cidr=zone.cidrs[0],
                vlan_id=zone.vlan_id,
                zone=zone.name,
                environment=zone.environment,
                exposure_level=zone.exposure_level,
            ).to_graph_node()
            await self._kg.upsert_node(seg_node)
            nodes_up += 1
            await self._kg.upsert_edge(
                GraphEdge(
                    edge_type=EdgeType.PROTECTED_BY,
                    source_id=seg_node.node_id,
                    source_label=NodeLabel.NETWORK_SEGMENT,
                    target_id=fw_node.node_id,
                    target_label=NodeLabel.DEVICE,
                    first_seen=now,
                    last_seen=now,
                    confidence=0.99,
                    evidence_ref=snap.evidence_digest,
                    investigation_id=investigation_id,
                )
            )
            edges_up += 1
        return nodes_up, edges_up

    # ------------------------------------------------------------------
    # Privileged Write Operations (Require AgentTrust ExecutionGrant!)
    # ------------------------------------------------------------------

    async def add_block_rule(
        self,
        *,
        dst_cidr: str,
        grant: ExecutionGrant,
        src_cidr: str = "0.0.0.0/0",
        dst_port: int | None = None,
        dst_port_range: tuple[int, int] | None = None,
        proto: FirewallProtocol = "any",
        priority: int = 100,
        action: FirewallAction = "drop",
        rule_id: str | None = None,
        description: str = "",
        terminate_matching_connections: bool = True,
        proposed_action: ProposedAction | None = None,
        investigation_id: UUID | None = None,
        now: datetime | None = None,
    ) -> FirewallMutationResult:
        """Privileged write: apply a block rule and terminate matching active sessions."""
        if action == "allow":
            msg = "add_block_rule only permits blocking actions ('deny', 'drop', 'reject')"
            raise FirewallProhibitedOperationError(msg)

        verified_grant = await self._verify_write_grant(
            operation="add_block_rule",
            allowed_tools=_BLOCK_TOOL_IDS,
            grant=grant,
            proposed_action=proposed_action,
            now=now,
        )

        prev_snap_id = self._latest_snapshot_id
        effective_rule_id = rule_id or f"block-{uuid4().hex[:10]}"
        new_rule = FirewallRule(
            rule_id=effective_rule_id,
            priority=priority,
            action=action,
            src_cidr=normalize_cidr(src_cidr),
            dst_cidr=normalize_cidr(dst_cidr),
            dst_port=dst_port,
            dst_port_range=dst_port_range,
            proto=proto,
            description=description,
            created_by=verified_grant.agent_id,
            grant_id=verified_grant.grant_id,
        )
        self._rules[effective_rule_id] = new_rule

        terminated: list[str] = []
        if terminate_matching_connections:
            for conn_id, conn in list(self._connections.items()):
                if conn.state == "terminated":
                    continue
                if new_rule.matches_packet(
                    src_ip=conn.src_ip,
                    dst_ip=conn.dst_ip,
                    dst_port=conn.dst_port,
                    proto=conn.proto,
                    src_zone=self._resolve_zone(conn.src_ip),
                    dst_zone=self._resolve_zone(conn.dst_ip),
                ):
                    self._connections[conn_id] = conn.model_copy(
                        update={"state": "terminated", "matched_rule_id": effective_rule_id}
                    )
                    terminated.append(conn_id)

        self._revision += 1
        new_snap = self._capture_snapshot(
            reason=f"add_block_rule:{effective_rule_id}",
            investigation_id=investigation_id or verified_grant.investigation_id,
        )
        await self._record_audit(
            event_type=AuditEventType.EXECUTION_COMPLETED,
            actor_id=verified_grant.agent_id,
            operation="add_block_rule",
            decision="executed",
            investigation_id=investigation_id or verified_grant.investigation_id,
            payload={
                "rule_id": effective_rule_id,
                "grant_id": str(verified_grant.grant_id),
                "previous_snapshot_id": prev_snap_id,
                "new_snapshot_id": new_snap.snapshot_id,
                "terminated_connections": terminated,
            },
        )
        return FirewallMutationResult(
            firewall_id=self._firewall_id,
            operation="add_block_rule",
            revision=self._revision,
            previous_snapshot_id=prev_snap_id,
            new_snapshot_id=new_snap.snapshot_id,
            rule_id=effective_rule_id,
            terminated_connections=tuple(sorted(terminated)),
            grant_id=verified_grant.grant_id,
            evidence_digest=new_snap.evidence_digest,
        )

    async def remove_rule(
        self,
        rule_id: str,
        *,
        grant: ExecutionGrant,
        proposed_action: ProposedAction | None = None,
        investigation_id: UUID | None = None,
        now: datetime | None = None,
    ) -> FirewallMutationResult:
        """Privileged write: remove an existing rule (requires valid `ExecutionGrant`)."""
        verified_grant = await self._verify_write_grant(
            operation="remove_rule",
            allowed_tools=_REMOVE_TOOL_IDS,
            grant=grant,
            proposed_action=proposed_action,
            now=now,
        )
        if rule_id not in self._rules:
            msg = f"Firewall rule not found: {rule_id!r}"
            raise FirewallRuleNotFoundError(msg)

        prev_snap_id = self._latest_snapshot_id
        del self._rules[rule_id]
        self._revision += 1
        new_snap = self._capture_snapshot(
            reason=f"remove_rule:{rule_id}",
            investigation_id=investigation_id or verified_grant.investigation_id,
        )
        await self._record_audit(
            event_type=AuditEventType.EXECUTION_COMPLETED,
            actor_id=verified_grant.agent_id,
            operation="remove_rule",
            decision="executed",
            investigation_id=investigation_id or verified_grant.investigation_id,
            payload={
                "rule_id": rule_id,
                "grant_id": str(verified_grant.grant_id),
                "previous_snapshot_id": prev_snap_id,
                "new_snapshot_id": new_snap.snapshot_id,
            },
        )
        return FirewallMutationResult(
            firewall_id=self._firewall_id,
            operation="remove_rule",
            revision=self._revision,
            previous_snapshot_id=prev_snap_id,
            new_snapshot_id=new_snap.snapshot_id,
            rule_id=rule_id,
            grant_id=verified_grant.grant_id,
            evidence_digest=new_snap.evidence_digest,
        )

    async def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        grant: ExecutionGrant,
        reason: str = "rollback",
        proposed_action: ProposedAction | None = None,
        investigation_id: UUID | None = None,
        now: datetime | None = None,
    ) -> FirewallMutationResult:
        """Privileged write: roll back exact firewall ACL rules & zones to `snapshot_id`."""
        verified_grant = await self._verify_write_grant(
            operation="restore_snapshot",
            allowed_tools=_ROLLBACK_TOOL_IDS,
            grant=grant,
            proposed_action=proposed_action,
            now=now,
        )
        target_snap = self.get_snapshot(snapshot_id)
        prev_snap_id = self._latest_snapshot_id

        self._rules = {r.rule_id: r for r in target_snap.rules}
        self._zones = {z.zone_id: z for z in target_snap.zones}
        self._revision += 1

        new_snap = self._capture_snapshot(
            reason=f"restore_snapshot:{snapshot_id}:{reason}",
            investigation_id=investigation_id or verified_grant.investigation_id,
        )
        await self._record_audit(
            event_type=AuditEventType.ROLLBACK_TRIGGERED,
            actor_id=verified_grant.agent_id,
            operation="restore_snapshot",
            decision="rolled_back",
            investigation_id=investigation_id or verified_grant.investigation_id,
            payload={
                "restored_from_snapshot_id": snapshot_id,
                "previous_snapshot_id": prev_snap_id,
                "new_snapshot_id": new_snap.snapshot_id,
                "config_sha256": new_snap.config_sha256,
                "grant_id": str(verified_grant.grant_id),
            },
        )
        return FirewallMutationResult(
            firewall_id=self._firewall_id,
            operation="restore_snapshot",
            revision=self._revision,
            previous_snapshot_id=prev_snap_id,
            new_snapshot_id=new_snap.snapshot_id,
            grant_id=verified_grant.grant_id,
            evidence_digest=new_snap.evidence_digest,
        )

    # ------------------------------------------------------------------
    # Permanently Prohibited Operations (Non-Overridable Safety Boundary)
    # ------------------------------------------------------------------

    async def disable_firewall(
        self,
        *,
        grant: ExecutionGrant | None = None,
        investigation_id: UUID | None = None,
    ) -> None:
        """Permanently rejected: disabling a firewall is unconditionally prohibited (§4.4)."""
        actor = grant.agent_id if grant is not None else "unknown"
        await self._record_audit(
            event_type=AuditEventType.POLICY_VIOLATION_ATTEMPT,
            actor_id=actor,
            operation="disable_firewall",
            decision="denied_prohibited",
            investigation_id=investigation_id
            or (grant.investigation_id if grant is not None else None),
            payload={"reason": "disable_firewall is permanently prohibited"},
        )
        msg = (
            f"Permanently prohibited operation: 'disable_firewall' on "
            f"{self._firewall_id!r} cannot be authorized or executed"
        )
        raise FirewallProhibitedOperationError(msg)
