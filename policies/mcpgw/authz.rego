# Baseline authorization policy pack (POL-009), M1; users and delegation in R2 (ADR 0016).
#
# Input (PEP/PDP contract, implementation brief §5):
#   {"principal": {"type": "agent" | "user" | "agent_for_user",
#                  "id": "<agent name>" | "user:<oid>", "client_id": "...", "roles": [...],
#                  "user": {"id": "<oid>"}},          # user and agent_for_user only
#    "action": "tools/list" | "tools/call",
#    "resource": {"server": "...", "tool": "...", "tier": "T3", "hosting": "...",
#                 "state": "approved", "destructive": false},
#    "context": {"request_id": "...", "time": "..."}}
#
# Data pushed by the gateway: data.mcpgw.registry.{agents, servers}.
#
# Who needs what (AUZ-005, intersection rule for delegation):
#   agent           role + agent grant (a grant with `tools` covers only those tools)
#   user            role + a user role the server opens to (servers[s].user_roles)
#   agent_for_user  role (the user's) + agent grant + on_behalf_of + the user's server access
# Destructive tools stay agent-only: no step-up or approval flow for users yet.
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
		_unsupported_principal(req),
		_unknown_action(req),
		_missing_role(req),
		_not_delegated(req),
		_no_grant(req),
		_tool_not_granted(req),
		_no_user_access(req),
		_server_state(req),
		_destructive(req),
	]
	r != null
]

principal_types := {"agent", "user", "agent_for_user"}

# Principals whose permissions come from an agent manifest, and from a signed-in user.
_agent_side := {"agent", "agent_for_user"}

_user_side := {"user", "agent_for_user"}

_registry_missing := {"policy_id": "mcpgw.registry_not_loaded", "reason": "registry data not loaded"} if {
	registry == null
} else := null

_unsupported_principal(req) := {"policy_id": "mcpgw.principal_type", "reason": sprintf("principal type %v is not supported", [req.principal.type])} if {
	not principal_types[req.principal.type]
} else := null

_unknown_action(req) := {"policy_id": "mcpgw.action_unknown", "reason": sprintf("action %v is not governed", [req.action])} if {
	not role_for_action[req.action]
} else := null

# The token's roles: the agent's own, or the user's in a delegated token.
_missing_role(req) := {"policy_id": "mcpgw.role_required", "reason": sprintf("%v lacks a role permitting %v", [_role_holder(req), req.action])} if {
	allowed := role_for_action[req.action]
	count({r | some r in req.principal.roles; allowed[r]}) == 0
} else := null

_role_holder(req) := "agent" if req.principal.type == "agent"

else := "user"

_not_delegated(req) := {"policy_id": "mcpgw.delegation_not_allowed", "reason": sprintf("agent %v may not act for users", [req.principal.id])} if {
	req.principal.type == "agent_for_user"
	not registry.agents[req.principal.id].on_behalf_of
} else := null

_no_grant(req) := {"policy_id": "mcpgw.grant_required", "reason": sprintf("agent has no grant for server %v", [req.resource.server])} if {
	_agent_side[req.principal.type]
	not registry.agents[req.principal.id].grants[req.resource.server]
} else := null

# AUZ-003: a grant may name the tools it covers; without `tools` it covers the whole server.
_tool_not_granted(req) := {"policy_id": "mcpgw.tool_not_granted", "reason": sprintf("agent's grant for server %v does not include tool %v", [req.resource.server, _tool_name(req)])} if {
	_agent_side[req.principal.type]
	granted := registry.agents[req.principal.id].grants[req.resource.server].tools
	not _tool_name(req) in granted
} else := null

# Never undefined: a request without a tool name is denied, not skipped.
_tool_name(req) := object.get(req.resource, "tool", null)

_no_user_access(req) := {"policy_id": "mcpgw.user_access_required", "reason": sprintf("user has no role that opens server %v", [req.resource.server])} if {
	_user_side[req.principal.type]
	not _user_opens(req)
} else := null

_user_opens(req) if {
	some r in req.principal.roles
	r in registry.servers[req.resource.server].user_roles
}

_server_state(req) := {"policy_id": "mcpgw.server_not_approved", "reason": sprintf("server state is %v", [req.resource.state])} if {
	req.resource.state != "approved"
	not _is_test_agent(req)
} else := null

# Sandbox access is for test agents acting as themselves, never for users.
_is_test_agent(req) if {
	req.principal.type == "agent"
	req.resource.state == "sandbox"
	req.principal.id in registry.servers[req.resource.server].test_agents
}

_destructive(req) := {"policy_id": "mcpgw.destructive_tool", "reason": _destructive_reason(req)} if {
	req.action == "tools/call"
	req.resource.destructive == true
	not _destructive_allowed(req)
} else := null

_destructive_allowed(req) if {
	req.principal.type == "agent"
	registry.agents[req.principal.id].grants[req.resource.server].allow_destructive
}

_destructive_reason(req) := "tool is destructive and the grant does not allow it" if {
	req.principal.type == "agent"
} else := "tool is destructive; users and agents acting for them cannot call destructive tools"

# --- Decisions ---------------------------------------------------------------------------

decide(req) := d if {
	reasons := deny_reasons(req)
	count(reasons) > 0
	d := object.union({"allow": false}, reasons[0])
} else := {"allow": true, "policy_id": "mcpgw.grant_allows", "reason": "role and grant match"}

decision := decide(input)

batch := [decide(r) | some r in input.requests]
