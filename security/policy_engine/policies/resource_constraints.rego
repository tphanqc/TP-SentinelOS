package sentinel.resources

import rego.v1

# Valid task types per action mode
read_only_task_types := {
	"triage",
	"investigation",
	"enrichment",
	"verification",
	"containment",
	"remediation",
	"rollback",
	"reporting",
}

privileged_write_task_types := {
	"containment",
	"remediation",
	"rollback",
}

# Strip optional resource prefix (e.g., `device:fw-lab-01` -> `fw-lab-01`)
strip_prefix(res) := parts[1] if {
	contains(res, ":")
	parts := split(res, ":")
} else := res

# Check whether target resource matches a single resource_scope constraint
resource_matches(target, allowed) if {
	lower(trim_space(target)) == lower(trim_space(allowed))
}

resource_matches(target, allowed) if {
	lower(trim_space(strip_prefix(target))) == lower(trim_space(strip_prefix(allowed)))
}

resource_matches(target, allowed) if {
	startswith(lower(trim_space(allowed)), "subnet:")
	cidr := strip_prefix(allowed)
	ip := strip_prefix(target)
	net.cidr_contains(cidr, ip)
}

target_in_resource_scope if {
	some allowed in input.agent.resource_scope
	resource_matches(input.action.target_resource, allowed)
}

# Violation 1: Cross-investigation mismatch
constraint_violations contains {
	"rule": "investigation_mismatch",
	"message": "Agent token investigation_id does not match action context investigation_id",
} if {
	input.agent.investigation_id != ""
	input.context.investigation_id != ""
	input.agent.investigation_id != input.context.investigation_id
}

# Violation 2: Task type incompatible with action mode
constraint_violations contains {
	"rule": "task_type_mismatch",
	"message": sprintf("Task type '%s' does not permit privileged_write actions", [input.context.task_type]),
} if {
	input.action.mode == "privileged_write"
	not (lower(trim_space(input.context.task_type)) in privileged_write_task_types)
}

constraint_violations contains {
	"rule": "task_type_mismatch",
	"message": sprintf("Unrecognized task type '%s'", [input.context.task_type]),
} if {
	input.action.mode == "read_only"
	not (lower(trim_space(input.context.task_type)) in read_only_task_types)
}

# Violation 3: Privileged writes require explicit non-empty resource_scope
constraint_violations contains {
	"rule": "missing_resource_scope",
	"message": "Privileged write actions require explicit resource_scope binding on agent identity",
} if {
	input.action.mode == "privileged_write"
	count(input.agent.resource_scope) == 0
}

# Violation 4: Non-empty resource_scope must cover target_resource
constraint_violations contains {
	"rule": "resource_scope_mismatch",
	"message": sprintf("Target resource '%s' is outside allowed agent resource_scope", [input.action.target_resource]),
} if {
	count(input.agent.resource_scope) > 0
	not target_in_resource_scope
}
