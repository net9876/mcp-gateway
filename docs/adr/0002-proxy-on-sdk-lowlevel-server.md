# ADR 0002: Build the proxy on the SDK's low-level Server and Client

- Status: accepted (M1)
- Date: 2026-12-10
- Requirements: PROTO-001, PROTO-013, PROTO-014, IDN-001, IDN-003

## Context

The brief (§4, M1) asks to check whether the SDK or a maintained library already offers a proxy before hand-rolling one. `mcp` 2.3.0 has no proxy/forwarding server. It does provide:

- `mcp.server.lowlevel.Server` with `on_list_tools` / `on_call_tool` handlers and `streamable_http_app()`, which already does revision negotiation for 2025-era (`initialize`) and 2026-07-28 (`server/discover`, stateless) clients, the `Mcp-Method`/`Mcp-Name` header-vs-body check (`HEADER_MISMATCH`), Host/Origin validation (`TransportSecuritySettings`, 421/403), and a `TokenVerifier` hook that produces `401` + `WWW-Authenticate: Bearer resource_metadata=…` and serves `/.well-known/oauth-protected-resource`.
- `mcp.Client(..., mode="auto")` for the upstream side, which talks to either protocol era.

## Decision

The data plane is a low-level `Server` whose handlers run the governance pipeline (principal → OPA → route → audit) and forward to upstreams through an SDK `Client`. The gateway does not parse MCP wire formats itself. Entra validation is a `TokenVerifier` implementation (`identity/tokens.py`).

M1 opens one upstream connection per request and caches `tools/list` per upstream (default 60 s). The egress HTTP client is created by the gateway per upstream with a host allow-list and no credentials, so the agent's token cannot reach an upstream.

## Consequences

- Protocol coverage on the client side is what the SDK serves (2025-03-26 … 2026-07-28 over Streamable HTTP). Legacy HTTP+SSE on the client side (PROTO-005) and cross-era bridging of server-initiated requests are M5 work.
- 2025-era clients hold stateful sessions in process memory; with more than one replica this needs the `StateStore` port (Redis) in M5. Until then the lab runs one replica.
- Per-request upstream connections add one discover/initialize round trip per call. Pooling is an M3 optimisation once per-server endpoints exist.
- Upstream tool annotations are untrusted: they can only make a tool more restricted (`destructiveHint` → treated as destructive), never less.
