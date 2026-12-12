# ADR 0009: Client sessions for the 2025-era handshake model

- Status: accepted (M5a)
- Date: 2026-12-11
- Requirements: PROTO-001, PROTO-002, PROTO-003, PROTO-013

## Context

Clients on protocol revisions 2025-03-26, 2025-06-18 and 2025-11-25 open a session with `initialize` and send `Mcp-Session-Id` on every later request. The SDK keeps those sessions in the memory of the process that created them. The lab runs up to three data-plane replicas, and Container Apps balances requests without affinity, so a later request that reaches another replica got `404 Session not found` (reproduced in a test with two gateways behind a round-robin transport). Cookie-based sticky sessions are not a fix: agents' HTTP clients often do not keep cookies.

Clients on 2026-07-28 are stateless by design and were not affected.

## Decision

- The SDK serves every MCP request **statelessly** (`stateless_http=True`).
- `HandshakeSessions` sits between authentication and the SDK and owns the 2025-era session:
  - an `initialize` request without a session ID gets a new random ID (256 bits) in the `Mcp-Session-Id` response header, and a record in the `StateStore`: owner (the agent's client ID), endpoint (`/mcp` or `/servers/{alias}/mcp`) and the requested protocol version;
  - any other request needs a live session owned by the same agent on the same endpoint. No ID gives 400; an unknown, expired, foreign or other-endpoint ID gives 404, the same answer in every case. Each refusal is audited (`session/lookup`, policy `gateway.session`);
  - `DELETE` ends the session (`session/close`);
  - sessions expire after `MCPGW_SESSION_IDLE_SECONDS` without use (default 1 hour);
  - Host, Origin and Content-Type checks (PROTO-013) run first, so they keep their 421/403/400 answers.
- Requests that declare a 2026-era `MCP-Protocol-Version` bypass the layer.
- **`StateStore` port** with three adapters, chosen by `MCPGW_STATE_STORE`:
  - `memory` (default): one process; development, tests, a single replica;
  - `database`: table `client_session` in the registry database. `last_seen` is written at most once a minute per session. Expired rows are removed when new sessions open;
  - `redis`: keys with a sliding TTL (`GETEX`), for deployments that run Redis.
- **The Azure lab uses `database`.** The brief planned Redis in Azure for M5. PostgreSQL is already there, costs nothing extra, and the load is one indexed read per request. Azure Managed Redis (an extra monthly charge, not priced yet) becomes worth it when request volume or a distributed rate limiter needs it; the adapter is ready, but Entra authentication to Redis is not implemented yet.

## Consequences

- Any replica serves any session, and a redeploy or a replica restart no longer ends sessions while the store keeps them.
- Lost in stateless mode, for handshake-era clients: the standalone GET stream for server-initiated messages, and server-to-client requests (sampling, elicitation, roots). The gateway does not bridge those in R1 anyway (architecture D6). `Last-Event-ID` resumption is R2 (PROTO-016).
- The layer relies on the SDK's `StreamableHTTPSessionManager.asgi_app` attribute. An SDK upgrade must keep the tests in `tests/unit/test_sessions.py` green.
