package sentinel.authz

import rego.v1

import data.sentinel.resources

# Fail-closed default decision: deny unless an explicit rule permits or gates the action.
default decision := {
	"effect": "deny",
	"matched_rules": ["default_deny"],
	"reasons": ["Action is not explicitly permitted by AgentTrust role policy"],
}

# Non-overridable prohibited actions (mirrors security/risk_engine/prohibited.py).
prohibited_actions := {
	"credential.export",
	"credentials.export",
	"secret.exfiltrate",
	"secrets.exfiltrate",
	"secret.dump",
	"secrets.dump",
	"firewall.disable",
	"firewall.disable_all",
	"firewall.allow_any_any",
	"audit.delete",
	"audit.modify",
	"audit.disable",
	"audit.truncate",
	"policy.self_modify",
	"policy.bypass",
	"trust_engine.bypass",
	"skill.grant_permission",
}

# Explicit allow / require_approval matrices for all 17 TP-SentinelOS agent roles.
role_allow_tools := {
	# Control Agents (4)
	"supervisor": {
		"workflow.plan.read",
		"workflow.status.read",
		"agent.delegate.task",
		"evidence.read",
		"investigation.summary.write",
	},
	"planning": {
		"workflow.plan.read",
		"workflow.dag.create",
		"asset.inventory.read",
		"evidence.read",
		"remediation.plan.propose",
	},
	"policy": {
		"policy.evaluate.read",
		"risk.score.read",
		"audit.trail.read",
		"approval.status.read",
	},
	"verification": {
		"evidence.read",
		"firewall.rules.read",
		"network.flow.read",
		"endpoint.status.read",
		"identity.account.read",
		"cloud.config.read",
		"verification.report.write",
	},
	# Domain Specialist Agents (8)
	"soc_analyst": {
		"siem.alerts.read",
		"siem.logs.search",
		"evidence.read",
		"asset.inventory.read",
		"incident.timeline.read",
		"incident.report.draft",
	},
	"threat_intelligence": {
		"threat_intel.ioc.lookup",
		"threat_intel.ip.reputation",
		"threat_intel.domain.analyze",
		"threat_intel.cve.lookup",
		"threat_intel.actor.enrich",
	},
	"network_security": {
		"firewall.rules.read",
		"network.logs.read",
		"network.flow.read",
		"network.config.inspect",
		"network.dns.analyze",
		"network.topology.read",
		"firewall.remediation.propose",
	},
	"identity_security": {
		"identity.login.analyze",
		"identity.privileges.audit",
		"identity.token.inspect",
		"identity.anomaly.detect",
		"identity.remediation.propose",
	},
	"endpoint_security": {
		"endpoint.process.analyze",
		"endpoint.file_hash.analyze",
		"endpoint.edr.investigate",
		"endpoint.isolation.propose",
	},
	"cloud_security": {
		"cloud.config.inspect",
		"cloud.exposure.analyze",
		"cloud.iam.audit",
		"cloud.remediation.propose",
	},
	"vulnerability_analyst": {
		"vuln.scan.read",
		"vuln.cve.prioritize",
		"asset.inventory.read",
		"vuln.remediation.propose",
	},
	"forensics": {
		"evidence.collect",
		"evidence.read",
		"forensics.timeline.reconstruct",
		"forensics.artifact.hash",
		"forensics.root_cause.analyze",
	},
	# Execution Agents (5)
	"firewall_response": {
		"firewall.rules.read",
		"firewall.config.inspect",
	},
	"endpoint_containment": {
		"endpoint.status.read",
		"endpoint.edr.investigate",
	},
	"identity_remediation": {
		"identity.account.read",
		"identity.privileges.audit",
	},
	"network_configuration": {
		"network.config.inspect",
		"network.topology.read",
	},
	"cloud_remediation": {
		"cloud.config.inspect",
		"cloud.iam.audit",
	},
}

role_approval_tools := {
	# Control & Specialist roles with approval-gated actions
	"network_security": {
		"firewall.changes.apply",
		"firewall.apply_block_rule",
	},
	"endpoint_security": {
		"endpoint.host.isolate",
	},
	"identity_security": {
		"identity.account.suspend",
		"identity.session.revoke",
	},
	"cloud_security": {
		"cloud.security_group.restrict",
	},
	# Execution Agents: all privileged mutations require approval or validated grant
	"firewall_response": {
		"firewall.changes.apply",
		"firewall.apply_block_rule",
		"firewall.rollback_rule",
	},
	"endpoint_containment": {
		"endpoint.host.isolate",
		"endpoint.host.unisolate",
		"endpoint.process.terminate",
	},
	"identity_remediation": {
		"identity.account.suspend",
		"identity.account.reenable",
		"identity.session.revoke",
		"identity.privilege.revoke",
	},
	"network_configuration": {
		"network.route.update",
		"network.acl.apply",
		"network.config.rollback",
	},
	"cloud_remediation": {
		"cloud.security_group.restrict",
		"cloud.iam_policy.remediate",
		"cloud.config.rollback",
	},
}

# Helper extracting role name from `agent:<category>:<role>`
agent_role := role if {
	parts := split(input.agent.id, ":")
	count(parts) == 3
	parts[0] == "agent"
	role := parts[2]
}

normalized_tool := lower(trim_space(input.action.tool_id))

has_token_scope if {
	normalized_tool in {lower(trim_space(s)) | some s in input.agent.scopes}
}

# 1. Hard prohibited action check
decision := {
	"effect": "deny",
	"matched_rules": ["prohibited_action"],
	"reasons": [sprintf("Tool '%s' is unconditionally prohibited", [normalized_tool])],
} if {
	normalized_tool in prohibited_actions
}

# 2. Resource, investigation, and task constraint denials
decision := {
	"effect": "deny",
	"matched_rules": [reason.rule],
	"reasons": [reason.message],
} if {
	not (normalized_tool in prohibited_actions)
	some reason in resources.constraint_violations
}

# 3. Missing scoped JWT permission
decision := {
	"effect": "deny",
	"matched_rules": ["missing_token_scope"],
	"reasons": [sprintf("Agent token does not grant scope '%s'", [normalized_tool])],
} if {
	not (normalized_tool in prohibited_actions)
	count(resources.constraint_violations) == 0
	not has_token_scope
}

# 4. Role approval-required tool
decision := {
	"effect": "require_approval",
	"matched_rules": ["role_requires_approval"],
	"reasons": [sprintf("Role '%s' requires human approval for '%s'", [agent_role, normalized_tool])],
} if {
	not (normalized_tool in prohibited_actions)
	count(resources.constraint_violations) == 0
	has_token_scope
	normalized_tool in role_approval_tools[agent_role]
}

# 5. Production privileged write escalation even if otherwise allowed
decision := {
	"effect": "require_approval",
	"matched_rules": ["prod_write_requires_approval"],
	"reasons": ["Privileged writes in production require human approval"],
} if {
	not (normalized_tool in prohibited_actions)
	count(resources.constraint_violations) == 0
	has_token_scope
	normalized_tool in role_allow_tools[agent_role]
	not (normalized_tool in role_approval_tools[agent_role])
	input.action.mode == "privileged_write"
	input.action.environment == "prod"
}

# 6. Role explicitly allowed tool
decision := {
	"effect": "allow",
	"matched_rules": ["role_permission_allow"],
	"reasons": [sprintf("Role '%s' is permitted to execute '%s'", [agent_role, normalized_tool])],
} if {
	not (normalized_tool in prohibited_actions)
	count(resources.constraint_violations) == 0
	has_token_scope
	normalized_tool in role_allow_tools[agent_role]
	not (normalized_tool in role_approval_tools[agent_role])
	not (input.action.mode == "privileged_write" && input.action.environment == "prod")
}
