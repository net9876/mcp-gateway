# Shadow policy (POL-004, ADR 0014): a candidate change, evaluated next to the enforced
# policy (mcpgw.authz) on every request when the gateway runs with MCPGW_SHADOW_POLICY=true.
# The gateway audits and counts where the two disagree and never enforces this one.
#
# To try a tightening, add a deny reason to candidate_reasons, for example:
#
#   candidate_reasons := [r |
#   	some r in [_t1_needs_destructive_grant]
#   	r != null
#   ]
#
#   _t1_needs_destructive_grant := {"policy_id": "mcpgw.candidate.t1", "reason": "..."} if {
#   	input.resource.tier == "T1"
#   	not authz.registry.agents[input.principal.id].grants[input.resource.server].allow_destructive
#   } else := null
#
# Read the report (`mcpgw policy shadow-report`), then move the rule into authz.rego and
# empty this list again. To try a loosening, change `base` instead.
package mcpgw.shadow

import rego.v1

import data.mcpgw.authz

# Candidate deny reasons for `input`, in order; the first names the decision. Empty = the
# shadow policy decides exactly like the enforced one.
candidate_reasons := []

# The enforced decision the candidates refine.
base := authz.decision

# array.slice, not candidate_reasons[0]: the literal [] above has the static type "empty
# array", and indexing it is a type error that stops OPA from loading the bundle.
decision := d if {
	some first in array.slice(candidate_reasons, 0, 1)
	d := object.union({"allow": false}, first)
} else := base

batch := [d |
	some r in input.requests
	d := decision with input as r
]
