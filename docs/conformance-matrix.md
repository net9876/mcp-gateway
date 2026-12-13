# Conformance matrix (M5)

Requirements: PROTO-001 to PROTO-006, acceptance criteria 1 and 2 (requirements §11).
Tests: `tests/conformance/` (`pytest -m conformance`, CI job `conformance`) and `tests/unit/test_sessions.py`, `test_sse_upstream.py`, `test_stdio_host.py`, `test_unbridgeable.py`.

Last full run: 2026-12-11, Windows 11 / Python 3.14 / Node.js 22.20. All cells pass.

## Upstreams

The protocol column is what the gateway's upstream connection negotiated, checked with a probe on 2026-12-11.

| Upstream | Transport | Protocol | Fixture |
|---|---|---|---|
| everything-http | Streamable HTTP | 2026-07-28, stateless | server-everything 2.4.1 `streamableHttp` |
| everything-sse | legacy HTTP+SSE | 2025-11-25 over the 2024-11-05 transport, session-based | server-everything 2.4.1 `sse` |
| everything-stdio | stdio, behind `mcpgw stdio-host` | 2026-07-28 | server-everything 2.4.1 `stdio` |
| py-modern | Streamable HTTP | 2026-07-28 (also serves the handshake model) | Python SDK 2.3 `MCPServer` |

server-everything is installed from `docker/stdio-servers/everything/package-lock.json`, the same lockfile the stdio host image and the lab fixture image (`docker/everything.Dockerfile`) use.

## Client revision × upstream: list tools, call `echo`

| Client → gateway | everything-http | everything-sse | everything-stdio | py-modern |
|---|---|---|---|---|
| 2026-07-28 (SDK, stateless) | ✅ | ✅ | ✅ | ✅ |
| 2025-11-25 (SDK, handshake) | ✅ | ✅ | ✅ | ✅ |
| 2025-06-18 (raw HTTP) | ✅ | ✅ | ✅ | ✅ |
| 2025-03-26 (raw HTTP, no version header) | ✅ | ✅ | ✅ | ✅ |

Each cell also checks the audit trail: one allowed `tools/call` per upstream, and `detail.upstream_transport = "sse"` for the SSE upstream. Handshake clients are additionally tested across two replicas that share a session store (`test_sessions.py`).

## Features the gateway does not bridge in R1 (architecture D6)

Tools that ask the caller for input through a server-to-client request get error **-32006** from the gateway. Its message names the missing capability, its data carries `policy_id: mcpgw.unbridgeable` and `required_capabilities`, and the call is audited with `error_code: unsupported_feature`.

| server-everything tool | Needs | Client 2026-07-28 | Client 2025-11-25 |
|---|---|---|---|
| `trigger-elicitation-request` | elicitation | -32006 ✅ | -32006 ✅ |
| `get-roots-list` | roots | -32006 ✅ | -32006 ✅ |
| `trigger-sampling-request` | sampling | the server's own tool error, passed through | same |

Over the handshake model, server-everything hides these tools when the client declares no capabilities. The gateway declares none, so they appear only on 2026-era upstreams.

## Not covered yet

- Resources, prompts, completions and subscriptions (PROTO-009 R2). The gateway and the stdio host relay tools only.
- Translating elicitation and sampling (MRTR, PROTO-004 R2) and the tasks extension (PROTO-010).
- `Last-Event-ID` resumption (PROTO-016, R2).
- Legacy HTTP+SSE on the **client** side of the gateway (PROTO-005 "both sides"). The upstream side is done.
- A signed stdio host image (acceptance criterion 2). It is built and scanned, but not signed; ADR 0010 lists the options.
