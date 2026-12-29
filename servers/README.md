# Internal test servers

Copies of MiniBank's two MCP servers, run in the gateway's own lab environment so they can be onboarded through the full procedure (M6g, ONB-008) without touching MiniBank's resources. MiniBank and this repository have the same owner and the MIT license.

| Folder | Original | What changed |
|---|---|---|
| `minibank-mcp-l2/` | MiniBank exercise server `minibank-mcp-l2` | Nothing in the code; header comments only. MCP SDK raised from 1.29.0 to 1.30.0 (HIGH CVEs, CI scan). Two synthetic payments. |
| `minibank-payments/` | New, not a copy (ADR 0018) | The two payments of `minibank-mcp-l2` for signed-in users: it checks the user's token itself and returns only payments shared with that user, or their risk signals (ADR 0019). |
| `minibank-policy-mcp/` | MiniBank exercise server `minibank-policy-mcp` | Reads the policy library from `policy-library/` in its image instead of MiniBank's blob storage: no Azure SDK, no identity. MCP SDK raised from 1.26.0 to 1.30.0 (HIGH CVEs, CI scan). |
| `minibank-policy-mcp/policy-library/` | [net9876/minibank](https://github.com/net9876/minibank) `data/policy-library` | Copied as is: three synthetic hold policies and their manifest. |

Images: `docker/minibank-mcp-l2.Dockerfile`, `docker/minibank-policy-mcp.Dockerfile` and `docker/minibank-payments.Dockerfile`. Manifests: `registry/servers/minibank-mcp-l2.yaml`, `minibank-policy-mcp.yaml` and `minibank-payments.yaml` (not approved yet). Evidence bundles: `docs/onboarding/evidence/`.

The servers use the 1.x MCP Python SDK (FastMCP, stateless Streamable HTTP, JSON responses), so they are also the lab's 2025-era internal upstreams.
