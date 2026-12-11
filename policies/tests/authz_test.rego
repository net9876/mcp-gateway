package mcpgw.authz_test

import rego.v1

import data.mcpgw.authz

reg := {
	"agents": {
		"agent-sample": {"owner": "owner-a", "grants": {"mslearn": {"allow_destructive": false}}},
		"agent-writer": {"owner": "owner-a", "grants": {"mslearn": {"allow_destructive": true}}},
		"agent-noaccess": {"owner": "owner-a", "grants": {}},
	},
	"servers": {
		"mslearn": {"state": "approved", "tier": "T3", "test_agents": []},
		"newsrv": {"state": "sandbox", "tier": "T3", "test_agents": ["agent-sample"]},
	},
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
