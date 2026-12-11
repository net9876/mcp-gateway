# Baseline authorization policy pack (POL-009), M1.
#
# Input (PEP/PDP contract, implementation brief §5):
#   {"principal": {"type": "agent", "id": "<agent name>", "client_id": "...", "roles": [...]},
#    "action": "tools/list" | "tools/call",
#    "resource": {"server": "...", "tool": "...", "tier": "T3", "hosting": "...",
#                 "state": "approved", "destructive": false},
#    "context": {"request_id": "...", "time": "..."}}
#
# Data pushed by the gateway: data.mcpgw.registry.{agents, servers}.
#
# Every decision is {"allow": bool, "policy_id": "...", "reason": "..."}; default deny.
package mcpgw.authz

import rego.v1

# Reference only data.mcpgw.registry (not the whole data tree): reading `data` would make
# every rule, tests included, a dependency of this one (rego_recursion_error).
default registry := null

registry := data.mcpgw.registry

role_for_action := {
	"tools/list": {"Mcp.Tools.Read", "Mcp.Tools.Invoke"},
	"tools/call": {"Mcp.Tools.Invoke"},
}

# --- Ordered deny reasons: the first that applies names the decision ----------------

deny_reasons(req) := [r |
	some r in [
		_registry_missing,
		_not_agent(req),
		_unknown_action(req),
		_missing_role(req),
		_no_grant(req),
		_server_state(req),
		_destructive(req),
	]
	r != null
]

_registry_missing := {"policy_id": "mcpgw.registry_not_loaded", "reason": "registry data not loaded"} if {
	registry == null
} else := null

_not_agent(req) := {"policy_id": "mcpgw.principal_type", "reason": "only agent principals are supported"} if {
	req.principal.type != "agent"
} else := null

_unknown_action(req) := {"policy_id": "mcpgw.action_unknown", "reason": sprintf("action %v is not governed", [req.action])} if {
	not role_for_action[req.action]
} else := null

_missing_role(req) := {"policy_id": "mcpgw.role_required", "reason": sprintf("agent lacks a role permitting %v", [req.action])} if {
	allowed := role_for_action[req.action]
	count({r | some r in req.principal.roles; allowed[r]}) == 0
} else := null

_no_grant(req) := {"policy_id": "mcpgw.grant_required", "reason": sprintf("agent has no grant for server %v", [req.resource.server])} if {
	not registry.agents[req.principal.id].grants[req.resource.server]
} else := null

_server_state(req) := {"policy_id": "mcpgw.server_not_approved", "reason": sprintf("server state is %v", [req.resource.state])} if {
	req.resource.state != "approved"
	not _is_test_agent(req)
} else := null

_is_test_agent(req) if {
	req.resource.state == "sandbox"
	req.principal.id in registry.servers[req.resource.server].test_agents
}

_destructive(req) := {"policy_id": "mcpgw.destructive_tool", "reason": "tool is destructive and the grant does not allow it"} if {
	req.action == "tools/call"
	req.resource.destructive == true
	not registry.agents[req.principal.id].grants[req.resource.server].allow_destructive
} else := null

# --- Decisions ---------------------------------------------------------------------------

decide(req) := d if {
	reasons := deny_reasons(req)
	count(reasons) > 0
	d := object.union({"allow": false}, reasons[0])
} else := {"allow": true, "policy_id": "mcpgw.grant_allows", "reason": "role and grant match"}

decision := decide(input)

batch := [decide(r) | some r in input.requests]
