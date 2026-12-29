# ADR 0019: A task grant limits arguments, and its issuer is asked before every call

Date: 2026-12-29. Status: accepted. Builds on ADR 0018. Counterpart: A2A Gateway ADR 0016, which has the task policy and the grant tree.

## Context

ADR 0018 lets the A2A Gateway narrow an agent to certain tools for one user. For a task that passes several agents this is too wide and too slow to stop: the agent may read any payment of the user, as often as it likes, until the signed limits expire, even if the user has ended the task.

## Decision

```mermaid
sequenceDiagram
    autonumber
    participant P as Agent of a task
    participant M as MCP Gateway
    participant A as A2A Gateway (grant tree)
    participant R as Upstream
    P->>M: tools/call + user token + signed limits with a grant
    Note over M: signature, audience, expiry, tenant, user, agent (ADR 0018)
    Note over M: arguments: only named ones, only listed values
    Note over M: OPA: agent grant and user role
    M->>A: POST /v1/grants/authorize (own identity):<br/>tool, hash of the arguments, call ID
    Note over A: not revoked, policy unchanged,<br/>call counted against the shared budget
    A-->>M: yes, or a reason
    M->>R: exchanged token; the record's access list still decides
```

1. **The signed limits may carry a grant**: its ID, task, resource, holder, and for each tool the arguments with their allowed values. A limit with half a grant is invalid. An argument that is not named is refused, as is any other value.
2. **`requires_grant: true` in an agent's manifest** refuses limits without a grant. The three task agents have it. The single-hop agent and machine-only agents do not, and nothing changes for them.
3. **The issuer is asked before every tool call and every listing**, after our own policy allowed the call and before any token is exchanged. The answer is never cached. No answer, an unknown answer or no configured address means no call (`grant_authority_unavailable`).
4. **A call has an ID**, so that a retry is counted once. A client may send `io.github.net9876.a2agw/call-id` in `_meta`; otherwise the tool and its arguments make the ID.
5. **It never adds a right.** Agent grants, user roles, approvals, pins and the upstream's own check apply as before.
6. **The issuer sees no content:** the tool name and a hash of the arguments. The audit records grant, holder, task and resource; the A2A Gateway's audit has the same grant with its `root_id`.
7. **A second tool on `minibank-payments`**, `get_risk_signals`, with the same check on the record. Two agents of one task thus need different tools on the same payment.

## Alternatives

- **Trust the signed limits until they expire.** No extra call, but revocation would take up to ten minutes and there would be no shared budget.
- **Count calls here.** Then two services would each hold half of one budget.
- **Read the A2A Gateway's tables.** Two services would share a schema and a database permission.

## Limits

- One more request for each call. In the lab it can also wake the A2A Gateway; it has 20 seconds.
- For agents that require a grant, the MCP Gateway now depends on the A2A Gateway. Others do not notice an outage.
- Only exact values can be allowed, not ranges or patterns.
- Refusals (revoked, expired, wrong argument, empty budget) were tested locally, not in Azure. Allowed calls ran in the lab on 2026-12-29.
