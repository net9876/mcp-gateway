# MCP Gateway

A governed gateway for the [Model Context Protocol](https://modelcontextprotocol.io). AI agents connect to one endpoint. For every request the gateway:

1. **authenticates** the agent (OAuth 2.0 bearer tokens, Microsoft Entra ID first),
2. **authorizes** the exact operation down to the tool with [OPA](https://www.openpolicyagent.org/) (default deny, every decision names its policy),
3. **routes** to the right upstream MCP server using the gateway's own upstream credential (the agent's token is never forwarded),
4. writes an **audit** event (no tokens, arguments only as a hash).

Upstream tools appear namespaced: `mslearn.microsoft_docs_search`.

> Status: early development (milestone M1 of release R1). Not production-ready. See `docs/implementation-brief.md`.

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
            gateway: validate token -> resolve agent -> OPA decision -> audit
            gateway --(no agent token; egress allow-list)--> upstream MCP servers
```

- Registry: `registry/servers/*.yaml` (one manifest per upstream), `registry/agents/*.yaml` (owner, grants).
- Policy: `policies/mcpgw/authz.rego`.
- Configuration: environment variables `MCPGW_*` (see `.env.example`).

## Development

See [CLAUDE.md](CLAUDE.md) for commands and conventions, [docs/testing.md](docs/testing.md) for test levels, and `docs/adr/` for decisions.

## License

To be confirmed before the repository is made public (Apache-2.0 proposed). See `LICENSE`.
