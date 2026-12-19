package mcpgw.authz_test

import rego.v1

import data.mcpgw.authz

reg := {
	"agents": {
		"agent-sample": {"owner": "owner-a", "grants": {"mslearn": {"allow_destructive": false}}},
		"agent-writer": {"owner": "owner-a", "grants": {"mslearn": {"allow_destructive": true}}},
		"agent-noaccess": {"owner": "owner-a", "grants": {}},
		"agent-delegate": {"owner": "owner-a", "on_behalf_of": true, "grants": {
			"mslearn": {"allow_destructive": true},
			"bank": {"allow_destructive": false},
		}},
	},
	"servers": {
		"mslearn": {"state": "approved", "tier": "T3", "test_agents": [], "user_roles": ["Mcp.Users.Lab"]},
		"newsrv": {"state": "sandbox", "tier": "T3", "test_agents": ["agent-sample"], "user_roles": ["Mcp.Users.Lab"]},
		"bank": {"state": "approved", "tier": "T2", "test_agents": [], "user_roles": ["Mcp.Users.Bank"]},
		"policydocs": {"state": "approved", "tier": "T3", "test_agents": [], "user_roles": ["Mcp.Users.Lab"]},
	},
}

# --- Users and agents acting for users (R2: IDN-005, IDN-007, AUZ-005) ------------------

ureq(type, id, roles, action, server, destructive) := {
	"principal": {"type": type, "id": id, "roles": roles, "user": {"id": "u1"}},
	"action": action,
	"resource": {"server": server, "tool": "t", "state": reg.servers[server].state, "destructive": destructive},
	"context": {},
}

lab_user := ["Mcp.Tools.Invoke", "Mcp.Users.Lab"]

decide(r) := d if {
	d := authz.decision with input as r with data.mcpgw.registry as reg
}

test_user_with_role_and_server_access_allowed if {
	d := decide(ureq("user", "user:u1", lab_user, "tools/call", "mslearn", false))
	d.allow == true
}

test_user_without_server_role_denied if {
	d := decide(ureq("user", "user:u1", lab_user, "tools/call", "bank", false))
	d.policy_id == "mcpgw.user_access_required"
}

test_user_without_action_role_denied if {
	d := decide(ureq("user", "user:u1", ["Mcp.Users.Lab"], "tools/call", "mslearn", false))
	d.policy_id == "mcpgw.role_required"
	d.reason == "user lacks a role permitting tools/call"
}

test_user_read_role_lists_only if {
	decide(ureq("user", "user:u1", ["Mcp.Tools.Read", "Mcp.Users.Lab"], "tools/list", "mslearn", false)).allow == true
	decide(ureq("user", "user:u1", ["Mcp.Tools.Read", "Mcp.Users.Lab"], "tools/call", "mslearn", false)).allow == false
}

test_user_never_reaches_sandbox if {
	d := decide(ureq("user", "user:u1", lab_user, "tools/call", "newsrv", false))
	d.policy_id == "mcpgw.server_not_approved"
}

test_user_cannot_call_destructive if {
	d := decide(ureq("user", "user:u1", lab_user, "tools/call", "mslearn", true))
	d.policy_id == "mcpgw.destructive_tool"
}

test_delegation_needs_both_sides if {
	# agent grant + user access: allowed
	decide(ureq("agent_for_user", "agent-delegate", lab_user, "tools/call", "mslearn", false)).allow == true

	# agent grant, no user access: denied (the user cannot reach bank)
	decide(ureq("agent_for_user", "agent-delegate", lab_user, "tools/call", "bank", false)).policy_id == "mcpgw.user_access_required"

	# user access, no agent grant: denied
	decide(ureq("agent_for_user", "agent-delegate", lab_user, "tools/call", "policydocs", false)).policy_id == "mcpgw.grant_required"
}

test_delegation_uses_the_users_roles if {
	d := decide(ureq("agent_for_user", "agent-delegate", ["Mcp.Users.Lab"], "tools/call", "mslearn", false))
	d.policy_id == "mcpgw.role_required"
}

test_delegation_refused_for_agent_without_flag if {
	d := decide(ureq("agent_for_user", "agent-sample", lab_user, "tools/call", "mslearn", false))
	d.policy_id == "mcpgw.delegation_not_allowed"
}

test_delegated_destructive_denied_even_with_agent_grant if {
	d := decide(ureq("agent_for_user", "agent-delegate", lab_user, "tools/call", "mslearn", true))
	d.policy_id == "mcpgw.destructive_tool"
}

test_unknown_principal_type_denied if {
	d := decide(ureq("service", "x", lab_user, "tools/call", "mslearn", false))
	d.policy_id == "mcpgw.principal_type"
}

req(agent, roles, action, server, state, destructive) := {
	"principal": {"type": "agent", "id": agent, "roles": roles},
	"action": action,
	"resource": {"server": server, "tool": "t", "state": state, "destructive": destructive},
	"context": {},
}

test_allow_call_with_role_and_grant if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.allow == true
	d.policy_id == "mcpgw.grant_allows"
}

test_default_deny_without_registry if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", false)
	d.allow == false
	d.policy_id == "mcpgw.registry_not_loaded"
}

test_deny_no_role if {
	d := authz.decision with input as req("agent-noaccess", [], "tools/call", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.allow == false
	d.policy_id == "mcpgw.role_required"
}

test_read_role_cannot_call if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Read"], "tools/call", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.policy_id == "mcpgw.role_required"
}

test_read_role_can_list if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Read"], "tools/list", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.allow == true
}

test_deny_no_grant if {
	d := authz.decision with input as req("agent-noaccess", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.policy_id == "mcpgw.grant_required"
}

# --- Grants limited to named tools (AUZ-003) ---------------------------------------------

limited := json.patch(reg, [
	{"op": "add", "path": "/agents/agent-sample/grants/mslearn/tools", "value": ["search"]},
	{"op": "add", "path": "/agents/agent-delegate/grants/mslearn/tools", "value": ["search"]},
])

tool_req(r, tool) := json.patch(r, [{"op": "replace", "path": "/resource/tool", "value": tool}])

decide_limited(r) := d if {
	d := authz.decision with input as r with data.mcpgw.registry as limited
}

test_tool_grant_allows_only_named_tool if {
	some action in ["tools/list", "tools/call"]
	r := req("agent-sample", ["Mcp.Tools.Invoke"], action, "mslearn", "approved", false)
	decide_limited(tool_req(r, "search")).allow == true
	d := decide_limited(tool_req(r, "fetch"))
	d.allow == false
	d.policy_id == "mcpgw.tool_not_granted"
}

test_tool_grant_applies_to_agent_acting_for_user if {
	r := ureq("agent_for_user", "agent-delegate", lab_user, "tools/call", "mslearn", false)
	decide_limited(tool_req(r, "search")).allow == true
	decide_limited(tool_req(r, "fetch")).policy_id == "mcpgw.tool_not_granted"
}

test_tool_grant_does_not_limit_direct_users if {
	r := ureq("user", "user:u1", lab_user, "tools/call", "mslearn", false)
	decide_limited(tool_req(r, "fetch")).allow == true
}

test_missing_tool_name_denied_by_limited_grant if {
	r := req("agent-sample", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", false)
	decide_limited(tool_req(r, null)).policy_id == "mcpgw.tool_not_granted"
	decide_limited(json.remove(r, ["/resource/tool"])).allow == false
}

test_deny_unknown_agent if {
	d := authz.decision with input as req("stranger", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.policy_id == "mcpgw.grant_required"
}

test_deny_unapproved_server if {
	r := json.patch(req("agent-writer", ["Mcp.Tools.Invoke"], "tools/call", "newsrv", "sandbox", false), [{"op": "add", "path": "/resource/server", "value": "newsrv"}])
	reg2 := json.patch(reg, [{"op": "add", "path": "/agents/agent-writer/grants/newsrv", "value": {"allow_destructive": false}}])
	d := authz.decision with input as r with data.mcpgw.registry as reg2
	d.policy_id == "mcpgw.server_not_approved"
}

test_sandbox_test_agent_allowed if {
	reg2 := json.patch(reg, [{"op": "add", "path": "/agents/agent-sample/grants/newsrv", "value": {"allow_destructive": false}}])
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "tools/call", "newsrv", "sandbox", false)
		with data.mcpgw.registry as reg2
	d.allow == true
}

test_deny_destructive_without_flag if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", true)
		with data.mcpgw.registry as reg
	d.policy_id == "mcpgw.destructive_tool"
}

test_allow_destructive_with_flag if {
	d := authz.decision with input as req("agent-writer", ["Mcp.Tools.Invoke"], "tools/call", "mslearn", "approved", true)
		with data.mcpgw.registry as reg
	d.allow == true
}

test_destructive_tool_still_listed if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "tools/list", "mslearn", "approved", true)
		with data.mcpgw.registry as reg
	d.allow == true
}

test_unknown_action_denied if {
	d := authz.decision with input as req("agent-sample", ["Mcp.Tools.Invoke"], "resources/read", "mslearn", "approved", false)
		with data.mcpgw.registry as reg
	d.policy_id == "mcpgw.action_unknown"
}

test_batch_preserves_order if {
	b := authz.batch with input as {"requests": [
		req("agent-sample", ["Mcp.Tools.Invoke"], "tools/list", "mslearn", "approved", false),
		req("agent-noaccess", [], "tools/list", "mslearn", "approved", false),
	]}
		with data.mcpgw.registry as reg
	b[0].allow == true
	b[1].allow == false
}
