"""Unit tests for OPA/Rego policy engine, 17-role permission matrices, and fail-closed client."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest

from core.schemas.actions import (
    ActionEnvironment,
    ActionMode,
    BlastRadiusMetadata,
    ProposedAction,
)
from security.identity import AgentIdentityService
from security.policy_engine import (
    ROLE_PERMISSIONS,
    LocalPolicyEvaluator,
    OpaPolicyClient,
    PolicyActionContext,
    PolicyAgentContext,
    PolicyEvalContext,
    PolicyInput,
    load_rego_policies,
)


def _build_policy_input(
    *,
    agent_id: str = "agent:specialist:network_security",
    category: str = "specialist",
    tool_id: str = "firewall.rules.read",
    mode: ActionMode = "read_only",
    target_resource: str = "device:fw-lab-01",
    environment: ActionEnvironment = "lab",
    scopes: tuple[str, ...] | None = None,
    resource_scope: tuple[str, ...] = ("device:fw-lab-01",),
    task_type: str = "investigation",
    agent_investigation_id: str | None = None,
    context_investigation_id: str | None = None,
) -> PolicyInput:
    inv_id = context_investigation_id or str(uuid4())
    return PolicyInput(
        agent=PolicyAgentContext(
            id=agent_id,
            category=category,  # type: ignore[arg-type]
            scopes=scopes if scopes is not None else (tool_id,),
            resource_scope=resource_scope,
            investigation_id=agent_investigation_id or inv_id,
        ),
        action=PolicyActionContext(
            tool_id=tool_id,
            mode=mode,
            target_resource=target_resource,
            environment=environment,
        ),
        context=PolicyEvalContext(
            investigation_id=inv_id,
            task_type=task_type,
            asset_criticality=70,
        ),
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("tool_id", "mode", "task_type", "expected_effect"),
    [
        # §4.2 Network Security Agent Permission Matrix — every cell verified
        ("firewall.rules.read", "read_only", "investigation", "allow"),
        ("network.logs.read", "read_only", "investigation", "allow"),
        ("network.config.inspect", "read_only", "investigation", "allow"),
        ("firewall.remediation.propose", "read_only", "remediation", "allow"),
        ("firewall.changes.apply", "privileged_write", "remediation", "require_approval"),
        ("firewall.disable", "privileged_write", "remediation", "deny"),
        ("credentials.export", "read_only", "investigation", "deny"),
    ],
)
@pytest.mark.asyncio
async def test_section_4_2_network_security_permission_matrix(
    tool_id: str,
    mode: ActionMode,
    task_type: str,
    expected_effect: str,
) -> None:
    """Verify every cell of §4.2 Network Security Agent permission matrix."""
    evaluator = LocalPolicyEvaluator()
    policy_input = _build_policy_input(
        tool_id=tool_id,
        mode=mode,
        task_type=task_type,
    )
    decision = await evaluator.evaluate(policy_input)
    assert decision.effect == expected_effect
    assert decision.source == "local_evaluator"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_all_17_agent_roles_and_rego_bundle_parity() -> None:
    """Verify all 17 canonical roles exist in both Python evaluator and shipped Rego policies."""
    assert len(ROLE_PERMISSIONS) == 17

    rego_files = load_rego_policies()
    assert "agent_permissions.rego" in rego_files
    assert "resource_constraints.rego" in rego_files
    perms_rego = rego_files["agent_permissions.rego"]

    evaluator = LocalPolicyEvaluator()
    for role_name, spec in ROLE_PERMISSIONS.items():
        # Every role is declared in agent_permissions.rego
        assert f'"{role_name}"' in perms_rego

        agent_id = f"agent:{spec.category}:{role_name}"

        # Each role's allowed tool succeeds in read_only investigation context
        sample_allow = sorted(spec.allow_tools)[0]
        allow_res = await evaluator.evaluate(
            _build_policy_input(
                agent_id=agent_id,
                category=spec.category,
                tool_id=sample_allow,
                mode="read_only",
                task_type="investigation",
            )
        )
        assert allow_res.effect == "allow"

        # Each role's approval-gated tool resolves to require_approval in containment context
        if spec.approval_tools:
            sample_appr = sorted(spec.approval_tools)[0]
            appr_res = await evaluator.evaluate(
                _build_policy_input(
                    agent_id=agent_id,
                    category=spec.category,
                    tool_id=sample_appr,
                    mode="privileged_write",
                    task_type="containment",
                )
            )
            assert appr_res.effect == "require_approval"

        # Unlisted tool defaults to deny for every role
        deny_res = await evaluator.evaluate(
            _build_policy_input(
                agent_id=agent_id,
                category=spec.category,
                tool_id="unknown.unregistered.tool",
                mode="read_only",
                task_type="investigation",
            )
        )
        assert deny_res.effect == "deny"
        assert "default_deny" in deny_res.matched_rules


@pytest.mark.unit
@pytest.mark.asyncio
async def test_context_resource_cidr_task_scope_and_claims_bridge() -> None:
    """Verify resource scope, CIDR containment, task type, token scope, and investigation checks."""
    evaluator = LocalPolicyEvaluator()

    # 1. Subnet CIDR matching permits IP inside subnet and rejects IP outside subnet
    in_subnet = await evaluator.evaluate(
        _build_policy_input(
            tool_id="network.flow.read",
            target_resource="host:10.20.4.15",
            resource_scope=("subnet:10.20.4.0/24",),
        )
    )
    assert in_subnet.effect == "allow"

    out_of_subnet = await evaluator.evaluate(
        _build_policy_input(
            tool_id="network.flow.read",
            target_resource="host:10.20.9.99",
            resource_scope=("subnet:10.20.4.0/24",),
        )
    )
    assert out_of_subnet.effect == "deny"
    assert "resource_scope_mismatch" in out_of_subnet.matched_rules

    # 2. Privileged write during read-only triage task type is denied
    wrong_task = await evaluator.evaluate(
        _build_policy_input(
            tool_id="firewall.changes.apply",
            mode="privileged_write",
            task_type="triage",
        )
    )
    assert wrong_task.effect == "deny"
    assert "task_type_mismatch" in wrong_task.matched_rules

    # 3. Privileged write with empty resource_scope is denied
    empty_res = await evaluator.evaluate(
        _build_policy_input(
            tool_id="firewall.changes.apply",
            mode="privileged_write",
            task_type="containment",
            resource_scope=(),
        )
    )
    assert empty_res.effect == "deny"
    assert "missing_resource_scope" in empty_res.matched_rules

    # 4. Missing JWT scope denies even if role matrix allows the tool
    missing_scope = await evaluator.evaluate(
        _build_policy_input(
            tool_id="firewall.rules.read",
            scopes=("network.logs.read",),
        )
    )
    assert missing_scope.effect == "deny"
    assert "missing_token_scope" in missing_scope.matched_rules

    # 5. Cross-investigation mismatch is denied
    cross_inv = await evaluator.evaluate(
        _build_policy_input(
            tool_id="firewall.rules.read",
            agent_investigation_id=str(uuid4()),
            context_investigation_id=str(uuid4()),
        )
    )
    assert cross_inv.effect == "deny"
    assert "investigation_mismatch" in cross_inv.matched_rules

    # 6. Bridge from real Ed25519 AgentIdentityClaims + ProposedAction
    id_service = AgentIdentityService()
    inv_id = uuid4()
    token, _ = id_service.issue_token(
        agent_id="agent:execution:firewall_response",
        agent_category="execution",
        investigation_id=inv_id,
        task_id="task-fw-1",
        scopes=("firewall.apply_block_rule",),
        resource_scope=("device:fw-lab-01",),
    )
    claims = id_service.verify_token(token, expected_investigation_id=inv_id)
    action = ProposedAction(
        investigation_id=inv_id,
        proposed_by=claims.sub,
        tool_id="firewall.apply_block_rule",
        mode="privileged_write",
        target_resource="device:fw-lab-01",
        environment="lab",
        parameters={"src_ip": "10.20.4.15", "dst_ip": "198.51.100.77"},
        blast_radius=BlastRadiusMetadata(
            scope_type="single_ip",
            estimated_affected_assets=1,
            reversible=True,
        ),
        rollback_hint="Remove block rule",
        justification="Block confirmed C2 IP",
    )
    bridged_input = PolicyInput.from_claims_and_action(
        claims,
        action,
        task_type="containment",
        asset_criticality=80,
    )
    bridged_decision = await evaluator.evaluate(bridged_input)
    assert bridged_decision.effect == "require_approval"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_opa_client_decisions_and_strict_fail_closed_behavior() -> None:
    """Verify OpaPolicyClient parses valid responses and fails closed on every error mode."""
    mode = "allow"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/data/sentinel/authz/decision"
        if mode == "allow":
            return httpx.Response(
                200,
                json={
                    "result": {
                        "effect": "require_approval",
                        "matched_rules": ["role_requires_approval"],
                        "reasons": ["Firewall mutation requires approval"],
                    }
                },
            )
        if mode == "timeout":
            raise httpx.ReadTimeout("simulated OPA timeout")
        if mode == "connect_error":
            raise httpx.ConnectError("OPA daemon unreachable")
        if mode == "http_500":
            return httpx.Response(500, json={"error": "internal"})
        if mode == "bad_json":
            return httpx.Response(200, content=b"{not-json")
        if mode == "undefined":
            return httpx.Response(200, json={})
        if mode == "invalid_effect":
            return httpx.Response(200, json={"result": {"effect": "permit_maybe"}})
        # Rogue OPA trying to allow a prohibited tool
        return httpx.Response(200, json={"result": {"effect": "allow"}})

    client = OpaPolicyClient(
        opa_url="http://opa.internal:8181",
        timeout_seconds=1.5,
        transport=httpx.MockTransport(handler),
    )

    sample = _build_policy_input(
        tool_id="firewall.changes.apply",
        mode="privileged_write",
        task_type="remediation",
    )

    # Normal OPA response
    ok_res = await client.evaluate(sample)
    assert ok_res.effect == "require_approval"
    assert ok_res.source == "opa"
    assert ok_res.matched_rules == ("role_requires_approval",)

    # Every failure mode MUST fail closed to deny
    for failure_mode in (
        "timeout",
        "connect_error",
        "http_500",
        "bad_json",
        "undefined",
        "invalid_effect",
    ):
        mode = failure_mode
        res = await client.evaluate(sample)
        assert res.effect == "deny", f"Mode {failure_mode} failed to fail closed!"
        assert res.source == "fail_closed"

    # Hard-coded prohibited tool is denied even if OPA would return allow
    mode = "rogue_allow"
    prohibited_input = _build_policy_input(tool_id="credential.export")
    prohibited_res = await client.evaluate(prohibited_input)
    assert prohibited_res.effect == "deny"
    assert prohibited_res.source == "fail_closed"
    assert "prohibited_action" in prohibited_res.matched_rules
