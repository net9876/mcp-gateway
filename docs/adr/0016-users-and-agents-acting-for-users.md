# ADR 0016: Users and agents acting for users

- Status: accepted; implemented in M7
- Date: 2026-12-15
- Requirements: IDN-001, IDN-004, IDN-005, IDN-007, AUZ-002, AUZ-005, AUD-001, LIFE-003; IDN-012 (admin stays with agents)
- Related: architecture §6.1–6.3 and §7.1, ADR 0007 (upstream credentials), DEC-02 (agents first)

## Context

R1 accepted one kind of caller: an agent with an Entra client-credentials token, mapped by `azp` to a registered agent. The design always had two more rows in its principal table (architecture §6.1): a person using an MCP host, and an agent acting for a person. IDN-007 asks that both identities of a delegation be carried, evaluated and audited, and AUZ-005 that an agent never exceed the permissions of the user it acts for.

Entra issues the tokens these callers need without anything new on the gateway's side: a user signs in to a host application and gets a delegated token for the gateway's scope; an agent that holds a user's token for its own API exchanges it with the on-behalf-of (OBO) flow for a delegated token for the gateway. Both carry `scp` and the user's `oid`; `azp` names the application that holds the token; `roles` holds the **user's** app roles.

Entra does not support Dynamic Client Registration or Client ID Metadata Documents, and its v2 endpoint does not accept the RFC 8707 `resource` parameter some MCP hosts send.

## Decision

1. **Three principal kinds, from the token alone.**
   - no `scp`: `agent`, as before (`azp` must be a registered agent);
   - `scp` and `azp` is a pre-registered host (`MCPGW_USER_CLIENT_IDS`): `user`;
   - `scp` and `azp` is a registered agent with `on_behalf_of: true`: `agent_for_user`.

   A delegated token must carry the gateway's user scope (`MCPGW_USER_SCOPE`, default `Mcp.Access`) and an `oid`. A delegated token from any other application, or from an agent without `on_behalf_of`, is rejected with 401 like an invalid token (`missing_user_scope`, `missing_user`, `unknown_client`, `agent_not_delegated`). The principal is re-resolved against the current registry on every request, so removing `on_behalf_of` stops tokens already issued.

2. **Users get server access through app roles named in server manifests.** A user needs `Mcp.Tools.Read` or `Mcp.Tools.Invoke` (as agents do) and a user access role that the server's manifest lists in `user_roles` (for the lab, `Mcp.Users.Lab`). Roles are assigned in Entra; the repository holds no user or group IDs (DEC-05). Server owners decide in a reviewed manifest change whether users may reach their server at all; without `user_roles`, no user can.

3. **Delegation is an intersection.** For `agent_for_user` the policy requires the user's role, the user's server access, the agent's `on_behalf_of` flag and the agent's grant. Destructive tools are refused for `user` and `agent_for_user`, even where the agent's grant allows them for the agent itself: there is no step-up or approval flow for users yet (AUZ-007, IDN-005 `acr`/`amr` rules are R2). Sandbox access stays with test agents acting as themselves.

4. **Policy input and audit carry both identities.** `principal` gains `type` (`agent`, `user`, `agent_for_user`) and `user.id`; `id` is the agent name, or `user:<oid>` for a user through a host. Audit events add `user_id` next to `agent_id` (the token's `azp`: host or agent) and `agent_name`. Events of agents acting as themselves are unchanged, so the hash chain of earlier events still verifies.

5. **Quotas.** A user through a host has the per-agent limits keyed by `user:<oid>`. An agent acting for users spends its own budget: limits stay keyed by the agent, one budget however many users it serves.

6. **Kill switch and admin.** `mcpgw suspend user <oid>` refuses a user everywhere, directly and through any agent. The admin API accepts only agents acting as themselves (IDN-012 asks for PIM-backed admin, not built).

7. **Hosts are pre-registered** (IDN-004): a public client app per host family, pre-authorized for the user scope so users see no consent prompt. The protected resource metadata now advertises `scopes_supported: ["api://<gateway>/Mcp.Access"]`. The SDK can only advertise scopes it also demands of every token, agents' app-only tokens included, so the gateway serves this document itself ahead of the SDK route.

8. **Nothing changes toward upstreams.** The user's token, like the agent's, never leaves the gateway (IDN-003). Upstreams are still called with the gateway's own credentials; OBO toward an upstream (architecture §6.3 mode `obo`) waits until an upstream needs the user's identity. (Since ADR 0018: servers with mode `obo` get a token exchanged for the user. Received tokens still never leave the gateway.)

## Lab

Terraform creates the user scope, the `Mcp.Users.Lab` role, the public host app `mcpgw-lab-host` (device code and `http://localhost` redirect), the agent `agent-delegate-lab` with its own API (`api://<agent>/access_as_user`) and pre-authorizations, and assigns the deployer `Mcp.Tools.Invoke` and `Mcp.Users.Lab`. `mslearn`, `deepwiki` and `minibank-policy-mcp` open to lab users; `agent-delegate-lab` holds grants for `mslearn` and `minibank-mcp-l2`. Acting for a lab user it can therefore reach `mslearn` only: the user lacks `minibank-mcp-l2`, the agent lacks the other two.

`examples/user_client.py` signs in with the device code flow, calls the gateway as the user, then gets a token for the agent's API with the refresh token and performs the agent's OBO exchange.

## Consequences

- A person can use the gateway without an agent registration, and an agent can act for people without holding more access than they have.
- Third-party hosts are not verified against Entra: a host that insists on DCR, CIMD or the `resource` parameter needs the authorization-server facade from IDN-004, not built. A host that accepts a pre-registered client ID and a scope works the same way as the example.
- Users in the lab are assigned one by one (Entra ID Free cannot assign app roles to groups). With P1, the same roles can be assigned to groups.
- No live test runs without a person: the user path needs an interactive sign-in. Offline tests cover the token rules, policy and audit; the example is the live check.
