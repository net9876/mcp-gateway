# ADR 0006: Per-server endpoints, name collisions, rate and payload limits

- Status: accepted (M3)
- Date: 2026-12-11
- Requirements: SEC-006, POL-005, POL-006

## Context

M3 adds more upstream servers. Agents need one aggregated endpoint and, for clients that expect a single server, one endpoint per server. More servers also mean more ways for tool names to clash, and more load to bound.

## Decision

- **Endpoints.** `/mcp` aggregates every server the agent may see, with names `<alias>.<tool>`. `/servers/{alias}/mcp` exposes one server with the upstream's own tool names. Both are served by the same MCP app: a middleware rewrites the path and puts the alias in the ASGI scope, so authentication, transport security and audit are identical. An unknown alias gives an empty tool list, not a different error, so the endpoint does not reveal which servers exist.
- **Collisions (SEC-006).** Aliases cannot contain the separator (manifest schema), so routing is unambiguous. A name is never served when two tools would share it (an upstream listing the same name twice) or when it falls outside the MCP tool-name characters (`A-Z a-z 0-9 _ - .`, at most 128). Each problem is audited once per replica as `registry/collision` with policy `mcpgw.tool_collision`; a call to such a name is refused, never routed to one of the candidates.
- **Rate limits (POL-005).** Token buckets per agent (all requests, default `300/min`), per agent and server (`tools/call`, default `120/min`), and optionally per agent and tool. Manifests override in `limits` (`rate_per_agent`, and per tool under `limits.tools`). A refused call is a JSON-RPC error `-32004` with `policy_id`, the limit key and `retry_after_seconds`, plus an audit event.
- **Payload limits and timeouts (POL-006).** Whole HTTP body on MCP paths (default 1 MiB, HTTP 413); tool arguments size (256 KiB) and nesting depth (32); tool result size (4 MiB); per-tool timeout (default the upstream timeout, 30 s). All but the body and depth limits can be set per server and tool in the manifest. Errors use code `-32005` (limits) or `-32002` (upstream timeout).

## Consequences

- Limits are **per replica** in M3: with N replicas an agent can reach N times a limit. A shared store (Redis or the database) is needed before limits are a cost control rather than a safety net; that belongs with M5/M6.
- The response size is checked after the upstream answered, so it protects the agent and the audit pipeline, not the upstream. Streaming bodies are counted before the MCP app sees them.
- Per-agent budgets (calls per task or day) from POL-005 are not implemented yet.

## Update 2026-12-22: timeouts per server

- A manifest's `timeout_seconds` now also sets the wait for the upstream's reply. Before, the gateway-wide 30 seconds always applied there, so a higher value (`deepwiki`: 90) had no effect.
- `limits.list_timeout_seconds` sets the wait when listing a server's tools (default: the gateway-wide timeout). It is separate because every `tools/list` waits for the slowest server. Both MiniBank servers use 60: they scale to zero, and a cold start took up to 26 seconds.
