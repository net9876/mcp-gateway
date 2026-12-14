package mcpgw.shadow_test

import rego.v1

import data.mcpgw.authz
import data.mcpgw.shadow

reg := {
	"agents": {
		"agent-sample": {"owner": "owner-a", "grants": {"mslearn": {"allow_destructive": false}}},
		"agent-noaccess": {"owner": "owner-a", "grants": {}},
	},
	"servers": {"mslearn": {"state": "approved", "tier": "T3", "test_agents": []}},
}

req(agent, action) := {
	"principal": {"type": "agent", "id": agent, "roles": ["Mcp.Tools.Invoke"]},
	"action": action,
	"resource": {"server": "mslearn", "tool": "t", "state": "approved", "destructive": false},
	"context": {},
}

candidate := {"policy_id": "mcpgw.candidate.test", "reason": "candidate rule"}

test_without_candidates_shadow_equals_enforced_allow if {
	r := req("agent-sample", "tools/call")
	s := shadow.decision with input as r with data.mcpgw.registry as reg
	e := authz.decision with input as r with data.mcpgw.registry as reg
	s == e
	s.allow == true
}

test_without_candidates_shadow_equals_enforced_deny if {
	r := req("agent-noaccess", "tools/call")
	s := shadow.decision with input as r with data.mcpgw.registry as reg
	e := authz.decision with input as r with data.mcpgw.registry as reg
	s == e
	s.allow == false
}

test_candidate_denies_what_enforced_allows if {
	r := req("agent-sample", "tools/call")
	e := authz.decision with input as r with data.mcpgw.registry as reg
	s := shadow.decision with input as r
		with data.mcpgw.registry as reg
		with shadow.candidate_reasons as [candidate]
	e.allow == true
	s.allow == false
	s.policy_id == "mcpgw.candidate.test"
}

test_batch_decides_each_request if {
	b := shadow.batch with input as {"requests": [req("agent-sample", "tools/list"), req("agent-noaccess", "tools/list")]}
		with data.mcpgw.registry as reg
	[x.allow | some x in b] == [true, false]
	b[1].policy_id == "mcpgw.grant_required"
}

test_shadow_fails_closed_without_registry if {
	s := shadow.decision with input as req("agent-sample", "tools/call")
	s.allow == false
	s.policy_id == "mcpgw.registry_not_loaded"
}
