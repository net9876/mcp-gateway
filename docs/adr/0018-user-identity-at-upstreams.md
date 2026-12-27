# ADR 0018: The user's identity reaches an upstream that decides per record

Date: 2026-12-27. Status: proposed (accepted when this pull request is merged). Builds on ADR 0016; replaces its point 8 for servers with credential mode `obo`. Counterpart: A2A Gateway ADR 0015, which has the diagram of the whole chain.

## Context

Users and agents acting for them reach the gateway since ADR 0016, but every upstream still sees only the gateway. A payment that is shared with one user and not with another cannot be protected that way: the server that holds the record does not know who asks. Now there is such a server, and an agent that reaches this gateway through the A2A Gateway with limits set there.

## Decision

```mermaid
flowchart LR
    P[agent acting<br/>for the user] -- "user token, aud = gateway<br/>+ A2A-Gateway-Delegation" --> M{MCP Gateway}
    M -- "1. token and limits match<br/>2. tool within limits<br/>3. agent grant AND user role" --> M
    M -- "user token + own managed identity" --> E[Entra ID]
    E -- "token, aud = payments" --> M
    M -- "exchanged token only" --> R[minibank-payments]
    R -- "4. checks the token itself<br/>5. record shared with tid/oid?" --> R
```

1. **Credential mode `obo`.** The gateway exchanges the user's token at Entra for one with the upstream as audience, and sends only that. It proves itself with its managed identity, which the gateway's app registration trusts. There is no client secret. The mode is accepted only for internal servers that list `user_roles`.
2. **No user, no call.** An app-only caller is denied. If the exchange fails, the call fails as unavailable; no other credential is tried. Tool lists are fetched without a user, so the shared cache holds nothing personal.
3. **Signed limits.** An agent with `requires_delegation: true` must send `A2A-Gateway-Delegation`. The gateway checks the Ed25519 signature, issuer, audience and expiry, and that tenant, user and agent equal those of the token. The limits then narrow both `tools/list` and `tools/call`. They never add a right: grants, user roles, approvals and pins apply as before.
4. **The upstream decides.** `servers/minibank-payments` checks the token itself, accepts only tokens issued to this gateway for a user, and looks up the record's readers by tenant and object ID. A payment that is not shared gets the same answer as one that does not exist.
5. **Sessions and cached tokens belong to tenant, user and client**, not to the client alone.
6. **Audit** gains tenant, original caller and chain ID, which join the events with those of the A2A Gateway.

## Alternatives

- **Forward the user's token.** It has the wrong audience, and the upstream could replay it here (IDN-003).
- **Send the user as a header.** The upstream would have to trust everything that can reach it.
- **Filter payments in the gateway.** The gateway would need the data model of every upstream.

## Limits

- **Not proven in Entra yet.** Local tests use a stand-in for the token endpoint.
- `minibank-mcp-l2` still returns the same synthetic payments to machine-only agents. Real data must not be on both paths.
- Removing a role or a reader takes effect when tokens expire, or when the app restarts with the new settings. The kill switch works at once.
- Who reads which payment is an environment variable of the synthetic server, not a product feature.
