# MCP Gateway

A governed gateway for the [Model Context Protocol](https://modelcontextprotocol.io). AI agents, and people through an MCP host, connect to one endpoint. For every request the gateway:

1. **authenticates** the caller (OAuth 2.0 bearer tokens from Microsoft Entra ID): an agent acting as itself, a signed-in user, or an agent acting for a user (on-behalf-of),
2. **authorizes** the exact operation down to the tool with [OPA](https://www.openpolicyagent.org/) (default deny, every decision names its policy),
3. **routes** to the right upstream MCP server using the gateway's own upstream credential (the agent's token is never forwarded),
4. writes an **audit** event (no tokens, arguments only as a hash).

Upstream tools appear namespaced: `mslearn.microsoft_docs_search`.

> Status: complete as a lab build (milestones M0–M7, December 2026), running in an Azure lab. Not production-hardened: see the open items in `docs/implementation-brief.md` and the ADRs in `docs/adr/`.

What it does today: Entra authentication for agents and users (with delegation and the intersection rule), per-tool OPA policy, a registry with an onboarding lifecycle and tool pinning, upstream credentials from Key Vault, rate limits, quotas, concurrency limits and circuit breakers, DLP for secrets and card numbers, a hash-chained audit log with daily export, OpenTelemetry traces and metrics, and a kill switch for servers, tools, agents and users.

## Quick start (no cloud account needed)

Requires Docker and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run python scripts/dev_token.py init                 # local signing key for dev tokens
docker compose -f docker/compose.yaml up --build -d     # gateway + OPA + MCP test server
TOKEN=$(uv run python scripts/dev_token.py token dev-agent)
uv run python examples/agent_client.py --token "$TOKEN"
```

`dev-agent` is mapped to the sample agent in `registry/agents/agent-sample-lab.yaml`, which has grants for the public Microsoft Learn MCP server and the local `server-everything` fixture. Dev tokens are for local use only.

## How it fits together

```
agent --(Entra client-credentials token)--> gateway /mcp
user  --(host app, delegated token)-------> gateway /mcp
agent for user --(Entra on-behalf-of)-----> gateway /mcp
            gateway: validate token -> resolve agent -> OPA decision -> audit
            gateway --(no agent token; egress allow-list)--> upstream MCP servers
```

- Registry: `registry/servers/*.yaml` (one manifest per upstream; `user_roles` opens it to users), `registry/agents/*.yaml` (owner, grants, `on_behalf_of`).
- Users: `examples/user_client.py` signs in with the device code flow and calls the gateway as the user and through an agent acting for the user (ADR 0016).
- Policy: `policies/mcpgw/authz.rego`.
- Configuration: environment variables `MCPGW_*` (see `.env.example`).

## Development

See [CLAUDE.md](CLAUDE.md) for commands and conventions, [docs/testing.md](docs/testing.md) for test levels, and `docs/adr/` for decisions.

## License

[MIT](LICENSE).
