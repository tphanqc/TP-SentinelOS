"""Embedded deterministic Rego-equivalent policy evaluator and 17-role permission matrix.

Maintains 1:1 semantic parity with:
- `security/policy_engine/policies/agent_permissions.rego`
- `security/policy_engine/policies/resource_constraints.rego`

Used for offline deterministic unit/integration testing and local policy validation
while preserving strict fail-closed semantics.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from core.schemas.actions import (
    ActionEnvironment,
    ActionMode,
    ProposedAction,
    TrustDecisionOutcome,
)
from security.identity.tokens import AgentIdentityCategory, AgentIdentityClaims
from security.risk_engine.prohibited import is_prohibited_tool, normalize_tool_id

PolicySource = Literal["opa", "local_evaluator", "fail_closed"]

_AGENT_ID_RE = re.compile(r"^agent:(control|specialist|execution):([a-z0-9_]+)$")

READ_ONLY_TASK_TYPES: frozenset[str] = frozenset(
    {
        "triage",
        "investigation",
        "enrichment",
        "verification",
        "containment",
        "remediation",
        "rollback",
        "reporting",
    }
)
PRIVILEGED_WRITE_TASK_TYPES: frozenset[str] = frozenset(
    {
        "containment",
        "remediation",
        "rollback",
    }
)


class RolePermissionSpec(BaseModel):
    """Permission specification for one of the 17 canonical TP-SentinelOS agent roles."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str
    category: AgentIdentityCategory
    allow_tools: frozenset[str]
    approval_tools: frozenset[str] = frozenset()


ROLE_PERMISSIONS: dict[str, RolePermissionSpec] = {
    # Control Agents (4)
    "supervisor": RolePermissionSpec(
        role="supervisor",
        category="control",
        allow_tools=frozenset(
            {
                "workflow.plan.read",
                "workflow.status.read",
                "agent.delegate.task",
                "evidence.read",
                "investigation.summary.write",
            }
        ),
    ),
    "planning": RolePermissionSpec(
        role="planning",
        category="control",
        allow_tools=frozenset(
            {
                "workflow.plan.read",
                "workflow.dag.create",
                "asset.inventory.read",
                "evidence.read",
                "remediation.plan.propose",
            }
        ),
    ),
    "policy": RolePermissionSpec(
        role="policy",
        category="control",
        allow_tools=frozenset(
            {
                "policy.evaluate.read",
                "risk.score.read",
                "audit.trail.read",
                "approval.status.read",
            }
        ),
    ),
    "verification": RolePermissionSpec(
        role="verification",
        category="control",
        allow_tools=frozenset(
            {
                "evidence.read",
                "firewall.rules.read",
                "network.flow.read",
                "endpoint.status.read",
                "identity.account.read",
                "cloud.config.read",
                "verification.report.write",
            }
        ),
    ),
    # Domain Specialist Agents (8)
    "soc_analyst": RolePermissionSpec(
        role="soc_analyst",
        category="specialist",
        allow_tools=frozenset(
            {
                "siem.alerts.read",
                "siem.logs.search",
                "evidence.read",
                "asset.inventory.read",
                "incident.timeline.read",
                "incident.report.draft",
            }
        ),
    ),
    "threat_intelligence": RolePermissionSpec(
        role="threat_intelligence",
        category="specialist",
        allow_tools=frozenset(
            {
                "threat_intel.ioc.lookup",
                "threat_intel.ip.reputation",
                "threat_intel.domain.analyze",
                "threat_intel.cve.lookup",
                "threat_intel.actor.enrich",
            }
        ),
    ),
    "network_security": RolePermissionSpec(
        role="network_security",
        category="specialist",
        allow_tools=frozenset(
            {
                "firewall.rules.read",
                "network.logs.read",
                "network.flow.read",
                "network.config.inspect",
                "network.dns.analyze",
                "network.topology.read",
                "firewall.remediation.propose",
            }
        ),
        approval_tools=frozenset(
            {
                "firewall.changes.apply",
                "firewall.apply_block_rule",
            }
        ),
    ),
    "identity_security": RolePermissionSpec(
        role="identity_security",
        category="specialist",
        allow_tools=frozenset(
            {
                "identity.login.analyze",
                "identity.privileges.audit",
                "identity.token.inspect",
                "identity.anomaly.detect",
                "identity.remediation.propose",
            }
        ),
        approval_tools=frozenset(
            {
                "identity.account.suspend",
                "identity.session.revoke",
            }
        ),
    ),
    "endpoint_security": RolePermissionSpec(
        role="endpoint_security",
        category="specialist",
        allow_tools=frozenset(
            {
                "endpoint.process.analyze",
                "endpoint.file_hash.analyze",
                "endpoint.edr.investigate",
                "endpoint.isolation.propose",
            }
        ),
        approval_tools=frozenset({"endpoint.host.isolate"}),
    ),
    "cloud_security": RolePermissionSpec(
        role="cloud_security",
        category="specialist",
        allow_tools=frozenset(
            {
                "cloud.config.inspect",
                "cloud.exposure.analyze",
                "cloud.iam.audit",
                "cloud.remediation.propose",
            }
        ),
        approval_tools=frozenset({"cloud.security_group.restrict"}),
    ),
    "vulnerability_analyst": RolePermissionSpec(
        role="vulnerability_analyst",
        category="specialist",
        allow_tools=frozenset(
            {
                "vuln.scan.read",
                "vuln.cve.prioritize",
                "asset.inventory.read",
                "vuln.remediation.propose",
            }
        ),
    ),
    "forensics": RolePermissionSpec(
        role="forensics",
        category="specialist",
        allow_tools=frozenset(
            {
                "evidence.collect",
                "evidence.read",
                "forensics.timeline.reconstruct",
                "forensics.artifact.hash",
                "forensics.root_cause.analyze",
            }
        ),
    ),
    # Execution Agents (5)
    "firewall_response": RolePermissionSpec(
        role="firewall_response",
        category="execution",
        allow_tools=frozenset({"firewall.rules.read", "firewall.config.inspect"}),
        approval_tools=frozenset(
            {
                "firewall.changes.apply",
                "firewall.apply_block_rule",
                "firewall.rollback_rule",
            }
        ),
    ),
    "endpoint_containment": RolePermissionSpec(
        role="endpoint_containment",
        category="execution",
        allow_tools=frozenset({"endpoint.status.read", "endpoint.edr.investigate"}),
        approval_tools=frozenset(
            {
                "endpoint.host.isolate",
                "endpoint.host.unisolate",
                "endpoint.process.terminate",
            }
        ),
    ),
    "identity_remediation": RolePermissionSpec(
        role="identity_remediation",
        category="execution",
        allow_tools=frozenset({"identity.account.read", "identity.privileges.audit"}),
        approval_tools=frozenset(
            {
                "identity.account.suspend",
                "identity.account.reenable",
                "identity.session.revoke",
                "identity.privilege.revoke",
            }
        ),
    ),
    "network_configuration": RolePermissionSpec(
        role="network_configuration",
        category="execution",
        allow_tools=frozenset({"network.config.inspect", "network.topology.read"}),
        approval_tools=frozenset(
            {
                "network.route.update",
                "network.acl.apply",
                "network.config.rollback",
            }
        ),
    ),
    "cloud_remediation": RolePermissionSpec(
        role="cloud_remediation",
        category="execution",
        allow_tools=frozenset({"cloud.config.inspect", "cloud.iam.audit"}),
        approval_tools=frozenset(
            {
                "cloud.security_group.restrict",
                "cloud.iam_policy.remediate",
                "cloud.config.rollback",
            }
        ),
    ),
}


class PolicyAgentContext(BaseModel):
    """Agent identity projection sent to OPA / local policy evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=128)
    category: AgentIdentityCategory
    scopes: tuple[str, ...] = ()
    resource_scope: tuple[str, ...] = ()
    investigation_id: str = ""


class PolicyActionContext(BaseModel):
    """Action projection sent to OPA / local policy evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_id: str = Field(min_length=1, max_length=128)
    mode: ActionMode
    target_resource: str = Field(min_length=1, max_length=256)
    environment: ActionEnvironment = "lab"
    parameters: dict[str, Any] = Field(default_factory=dict)


class PolicyEvalContext(BaseModel):
    """Task and investigation context sent to OPA / local policy evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: str = Field(min_length=1, max_length=64)
    task_type: str = Field(min_length=1, max_length=64)
    asset_criticality: int = Field(default=75, ge=0, le=100)


class PolicyInput(BaseModel):
    """Canonical OPA input payload contract for `sentinel.authz.decision`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent: PolicyAgentContext
    action: PolicyActionContext
    context: PolicyEvalContext

    def to_opa_payload(self) -> dict[str, Any]:
        """Serialize into the exact `{"input": ...}` JSON payload expected by OPA."""
        return {"input": self.model_dump(mode="json")}

    @classmethod
    def from_claims_and_action(
        cls,
        claims: AgentIdentityClaims,
        action: ProposedAction,
        *,
        task_type: str,
        asset_criticality: int = 75,
    ) -> PolicyInput:
        """Build a `PolicyInput` from verified `AgentIdentityClaims` and a `ProposedAction`."""
        return cls(
            agent=PolicyAgentContext(
                id=claims.sub,
                category=claims.agent_category,
                scopes=claims.scopes,
                resource_scope=claims.resource_scope,
                investigation_id=str(claims.investigation_id),
            ),
            action=PolicyActionContext(
                tool_id=action.tool_id,
                mode=action.mode,
                target_resource=action.target_resource,
                environment=action.environment,
                parameters=dict(action.parameters),
            ),
            context=PolicyEvalContext(
                investigation_id=str(action.investigation_id),
                task_type=task_type,
                asset_criticality=asset_criticality,
            ),
        )


class PolicyDecision(BaseModel):
    """Deterministic policy authorization result returned by OPA or local evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    effect: TrustDecisionOutcome
    matched_rules: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    source: PolicySource = "local_evaluator"


def _strip_resource_prefix(resource: str) -> str:
    cleaned = resource.strip()
    if ":" in cleaned:
        return cleaned.split(":", 1)[1].strip()
    return cleaned


def _resource_matches(target: str, allowed: str) -> bool:
    norm_target = target.strip().lower()
    norm_allowed = allowed.strip().lower()
    if norm_target == norm_allowed:
        return True
    stripped_target = _strip_resource_prefix(norm_target)
    stripped_allowed = _strip_resource_prefix(norm_allowed)
    if stripped_target == stripped_allowed:
        return True
    if norm_allowed.startswith("subnet:"):
        try:
            network = ipaddress.ip_network(stripped_allowed, strict=False)
            ip_addr = ipaddress.ip_address(stripped_target)
            return ip_addr in network
        except ValueError:
            return False
    return False


def load_rego_policies() -> dict[str, str]:
    """Load all shipped `.rego` policy files from `security/policy_engine/policies/`."""
    policies_dir = Path(__file__).resolve().parent / "policies"
    bundles: dict[str, str] = {}
    for rego_file in sorted(policies_dir.glob("*.rego")):
        bundles[rego_file.name] = rego_file.read_text(encoding="utf-8")
    return bundles


class LocalPolicyEvaluator:
    """Deterministic Python policy evaluator matching the shipped OPA Rego policies."""

    def __init__(
        self,
        role_permissions: dict[str, RolePermissionSpec] | None = None,
    ) -> None:
        self._roles = dict(role_permissions) if role_permissions is not None else ROLE_PERMISSIONS

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        """Async wrapper around `evaluate_sync` satisfying the `PolicyEngine` protocol."""
        return self.evaluate_sync(policy_input)

    def evaluate_sync(self, policy_input: PolicyInput) -> PolicyDecision:
        """Deterministically evaluate role, token scope, task type, and resource constraints."""
        tool_id = normalize_tool_id(policy_input.action.tool_id)

        # 1. Hard prohibited action check
        if is_prohibited_tool(tool_id):
            return PolicyDecision(
                effect="deny",
                matched_rules=("prohibited_action",),
                reasons=(f"Tool '{tool_id}' is unconditionally prohibited",),
                source="local_evaluator",
            )

        # 2. Cross-investigation check
        if (
            policy_input.agent.investigation_id
            and policy_input.context.investigation_id
            and policy_input.agent.investigation_id != policy_input.context.investigation_id
        ):
            return PolicyDecision(
                effect="deny",
                matched_rules=("investigation_mismatch",),
                reasons=("Agent token investigation_id does not match action investigation_id",),
                source="local_evaluator",
            )

        # 3. Task type constraints
        task_type = policy_input.context.task_type.strip().lower()
        if policy_input.action.mode == "privileged_write":
            if task_type not in PRIVILEGED_WRITE_TASK_TYPES:
                return PolicyDecision(
                    effect="deny",
                    matched_rules=("task_type_mismatch",),
                    reasons=(
                        f"Task type '{task_type}' does not permit privileged_write actions",
                    ),
                    source="local_evaluator",
                )
        elif task_type not in READ_ONLY_TASK_TYPES:
            return PolicyDecision(
                effect="deny",
                matched_rules=("task_type_mismatch",),
                reasons=(f"Unrecognized task type '{task_type}'",),
                source="local_evaluator",
            )

        # 4. Resource scope constraints
        if (
            policy_input.action.mode == "privileged_write"
            and not policy_input.agent.resource_scope
        ):
            return PolicyDecision(
                effect="deny",
                matched_rules=("missing_resource_scope",),
                reasons=(
                    "Privileged write actions require explicit resource_scope binding",
                ),
                source="local_evaluator",
            )

        if policy_input.agent.resource_scope and not any(
            _resource_matches(policy_input.action.target_resource, allowed)
            for allowed in policy_input.agent.resource_scope
        ):
            return PolicyDecision(
                effect="deny",
                matched_rules=("resource_scope_mismatch",),
                reasons=(
                    f"Target resource '{policy_input.action.target_resource}' "
                    "is outside allowed agent resource_scope",
                ),
                source="local_evaluator",
            )

        # 5. Token scope check
        normalized_scopes = {normalize_tool_id(scope) for scope in policy_input.agent.scopes}
        if tool_id not in normalized_scopes:
            return PolicyDecision(
                effect="deny",
                matched_rules=("missing_token_scope",),
                reasons=(f"Agent token does not grant scope '{tool_id}'",),
                source="local_evaluator",
            )

        # 6. Validate agent ID format & role membership
        match = _AGENT_ID_RE.match(policy_input.agent.id.strip())
        if match is None:
            return PolicyDecision(
                effect="deny",
                matched_rules=("invalid_agent_id",),
                reasons=(f"Invalid agent identifier '{policy_input.agent.id}'",),
                source="local_evaluator",
            )
        id_category, role_name = match.group(1), match.group(2)
        role_spec = self._roles.get(role_name)
        if role_spec is None or role_spec.category != id_category or (
            role_spec.category != policy_input.agent.category
        ):
            return PolicyDecision(
                effect="deny",
                matched_rules=("unknown_or_mismatched_role",),
                reasons=(f"Agent role '{role_name}' is not authorized for category",),
                source="local_evaluator",
            )

        # 7. Role permission matrix check
        if tool_id in role_spec.approval_tools:
            return PolicyDecision(
                effect="require_approval",
                matched_rules=("role_requires_approval",),
                reasons=(f"Role '{role_name}' requires human approval for '{tool_id}'",),
                source="local_evaluator",
            )

        if tool_id in role_spec.allow_tools:
            if (
                policy_input.action.mode == "privileged_write"
                and policy_input.action.environment == "prod"
            ):
                return PolicyDecision(
                    effect="require_approval",
                    matched_rules=("prod_write_requires_approval",),
                    reasons=("Privileged writes in production require human approval",),
                    source="local_evaluator",
                )
            return PolicyDecision(
                effect="allow",
                matched_rules=("role_permission_allow",),
                reasons=(f"Role '{role_name}' is permitted to execute '{tool_id}'",),
                source="local_evaluator",
            )

        return PolicyDecision(
            effect="deny",
            matched_rules=("default_deny",),
            reasons=(
                f"Role '{role_name}' has no explicit permission rule for '{tool_id}'",
            ),
            source="local_evaluator",
        )
