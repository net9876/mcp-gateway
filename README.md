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

One local agent calls one allowed tool and one denied tool, and you see both decisions in the audit log. After the images are built, nothing leaves your machine: the only MCP server is the official test server (`server-everything`) in a container.

Requires Docker with Compose v2 (running), [uv](https://docs.astral.sh/uv/) and a free local port 8080. Run everything from the repository root. The commands are the same in Bash and PowerShell.

```bash
uv sync
uv run python scripts/dev_token.py init                              # local signing key in .dev/ (git-ignored)
docker compose -f docker/compose.quickstart.yaml up --build --wait   # gateway + OPA + PostgreSQL + test server
```

`--wait` returns when the gateway answers its health check; the first build takes a few minutes. To check by hand: `docker compose -f docker/compose.quickstart.yaml ps` shows four running services, and `http://localhost:8080/healthz` returns `{"status":"ok"}`.

If port 8080 is taken, choose another one before `up`, and keep it set for the commands below:

```bash
export MCPGW_QUICKSTART_PORT=18080       # Bash
```

```powershell
$env:MCPGW_QUICKSTART_PORT = "18080"     # PowerShell
```

### What success looks like

```bash
uv run python examples/quickstart_demo.py
```

The script signs a one-hour token for the agent `agent-quickstart-demo` with your local key (it never prints it), lists the tools, calls `everything.echo`, then asks for `everything.get-sum` by name although the list hides it. Real output (ids and times differ on every run):

```text
1. Tools visible to agent-quickstart-demo: everything.echo
2. Call everything.echo: ALLOWED
     Echo: hello from the quick start
3. Call everything.get-sum (not in the list, requested anyway): DENIED
     Denied by policy mcpgw.tool_not_granted: agent's grant for server everything does not include tool get-sum
4. Audit records of these two calls (matched by trace_id):
  ALLOW
    time            2026-12-19T15:15:23.519Z
    event_id        b9a0e5a939de4e26aced15cb291951de
    trace_id        0bc2a110e0177dbc1cc8ce12fa7d6877
    request_id      3
    agent_name      agent-quickstart-demo
    agent_id        quickstart-demo
    method          tools/call
    server          everything
    tool            echo
    decision        allow
    policy_id       mcpgw.grant_allows
    upstream_status ok
  DENY
    time            2026-12-19T15:15:23.823Z
    event_id        b4170b2cf72c4c759fd48206c1c5ad83
    trace_id        bee0cade0eb02c69ba8a6d76dca67829
    request_id      4
    agent_name      agent-quickstart-demo
    agent_id        quickstart-demo
    method          tools/call
    server          everything
    tool            get-sum
    decision        deny
    policy_id       mcpgw.tool_not_granted
    error_code      forbidden
PASS  same agent, same token: one call allowed, one denied by policy.
```

What this shows:

- **Same agent, same valid token, two outcomes.** The agent's grant in `examples/quickstart/registry/agents/agent-quickstart-demo.yaml` names one tool (`tools: [echo]`). Everything else on that server is denied by default, with the policy that decided: `mcpgw.tool_not_granted`.
- **The audit records belong to these calls.** The script sends its own trace id with each call and finds the records by it. (`request_id` is the JSON-RPC id, unique only within one client session.) Records hold the policy id but not the reason text, which goes to the client. They never hold tokens or raw arguments, only an argument hash.
- **The denied call was not forwarded.** The gateway records `upstream_status` and an upstream time only for calls it sent on; the DENY record has neither, and the script checks that.

The exit code is 0 only if the allowed call, the denied call and both audit records were as expected; 1 = something else happened, 3 = setup problem or gateway unreachable, 4 = token rejected.

### Denied by policy, or not authenticated?

A bad token never gets as far as a policy decision. To see the difference:

```bash
uv run python examples/quickstart_demo.py --bad-token expired     # or: tampered
```

```text
Request with a token that is expired: HTTP 401
  DENY
    time            2026-12-19T15:15:32.622Z
    event_id        9a43f93929d44873b09edcee07e4316a
    method          POST /mcp
    decision        deny
    policy_id       gateway.authentication
    error_code      token_expired
PASS  rejected before any policy decision: authentication, not a policy denial.
```

| What you see | Meaning | What to do |
|---|---|---|
| `Denied by policy mcpgw.tool_not_granted` | The token is valid; the agent may not use this tool. Expected for `get-sum`. | Nothing. To allow a tool, add it to the agent's grant. |
| `Denied by policy gateway.pdp_unavailable` | The gateway could not reach OPA and denies everything. | `docker compose -f docker/compose.quickstart.yaml ps`, then `logs opa`. |
| HTTP 401, exit code 4, audit `policy_id` `gateway.authentication` | The token was rejected; `error_code` says why. `unknown_agent`: another gateway answers on this port. `invalid_token`: `dev_token.py init` ran again after the gateway started. | `docker compose -f docker/compose.quickstart.yaml up --wait --force-recreate gateway` loads the new key. |
| `Upstream server 'everything' failed`, or no tools visible | The policy allowed the call, but the test server did not answer. | `docker compose -f docker/compose.quickstart.yaml logs everything` |
| `the gateway is not reachable`, exit code 3 | Nothing healthy answers on the port. | Is Docker running? `docker compose -f docker/compose.quickstart.yaml logs gateway` |
| `address already in use` during `up` | Port 8080 is taken. | Set `MCPGW_QUICKSTART_PORT` (above) and run `up` again. |
| `no local signing key`, exit code 3 | `.dev/` has no key yet. | `uv run python scripts/dev_token.py init`, then run the demo again. |

The full audit log is the gateway's standard output, one JSON line per event; the same lines form a hash chain in PostgreSQL that you can verify:

```bash
docker compose -f docker/compose.quickstart.yaml logs --no-log-prefix gateway
docker compose -f docker/compose.quickstart.yaml exec gateway mcpgw audit verify
```

### Stop and clean up

```bash
docker compose -f docker/compose.quickstart.yaml down -v --rmi local
```

This removes only the demo: its containers, network, database and the two images it built. The signing key stays in `.dev/`; delete that folder if you are done with it.

### Optional next step: a public MCP server

The full local stack adds the shared registry, including the public Microsoft Learn MCP server, so it needs internet access. It also uses port 8080: stop the demo first.

```bash
docker compose -f docker/compose.yaml up --build -d
TOKEN=$(uv run python scripts/dev_token.py token dev-agent)
uv run python examples/agent_client.py --token "$TOKEN"
```

In PowerShell the last two lines are:

```powershell
$TOKEN = uv run python scripts/dev_token.py token dev-agent
uv run python examples/agent_client.py --token $TOKEN
```

`dev-agent` is mapped to the sample agent in `registry/agents/agent-sample-lab.yaml`, which has grants for Microsoft Learn and the local test server, among others. If the script prints `no docs search tool visible`, Microsoft has changed that tool since its definition was approved: the gateway hides a changed tool until its pin in `registry/servers/mslearn.yaml` is reviewed and updated. Stop the stack with `docker compose -f docker/compose.yaml down -v`. Dev tokens are for local use only.

## How it fits together

```
agent --(Entra client-credentials token)--> gateway /mcp
user  --(host app, delegated token)-------> gateway /mcp
agent for user --(Entra on-behalf-of)-----> gateway /mcp
            gateway: validate token -> resolve agent -> OPA decision -> audit
            gateway --(no agent token; egress allow-list)--> upstream MCP servers
```

- Registry: `registry/servers/*.yaml` (one manifest per upstream; `user_roles` opens it to users), `registry/agents/*.yaml` (owner, grants per server, optionally limited to named `tools`, `on_behalf_of`).
- Users: `examples/user_client.py` signs in with the device code flow and calls the gateway as the user and through an agent acting for the user (ADR 0016). An upstream can also decide on the user itself: [ADR 0018](docs/adr/0018-user-identity-at-upstreams.md), off by default. For a task across several agents, a grant limits the arguments too: [ADR 0019](docs/adr/0019-task-grants-on-tool-calls.md), [guide](docs/task-grants.md).
- Policy: `policies/mcpgw/authz.rego`.
- Configuration: environment variables `MCPGW_*` (see `.env.example`).

## Development

See [CLAUDE.md](CLAUDE.md) for commands and conventions, [docs/testing.md](docs/testing.md) for test levels, and `docs/adr/` for decisions.

## License

[MIT](LICENSE).
