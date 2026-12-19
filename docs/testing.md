# Testing

| Command | What it runs |
|---|---|
| `uv run pytest` | Unit and in-process integration tests (no network). Tokens are signed locally with a fake JWKS; the upstream is an in-process MCP server. |
| `uv run pytest -m live` | Live test: gateway → the real public Microsoft Learn MCP server (needs internet, no credentials). |
| `docker run --rm -v "$PWD/policies:/p" openpolicyagent/opa:1.23.2 test /p -v` | Rego policy tests (or `opa test policies -v` with a local OPA). |
| `uv run python scripts/gen_traceability.py` | Regenerates `docs/traceability.md`. |

## Quick Start demo (Docker, no cloud account)

`examples/quickstart_demo.py` against `docker/compose.quickstart.yaml` is the end-to-end check of one allowed call, one denied call and their audit records with the real OPA and server-everything; commands and expected output are in the README. Its logic runs in-process in `tests/unit/test_quickstart_demo.py`.

## Manual live test against Entra (M1 acceptance, "one manual live test")

After the Entra apps exist (M1 Terraform `entra` module):

1. Put the gateway values in `.env` (`MCPGW_TENANT_ID`, `MCPGW_AUDIENCE`, agent client IDs) and start OPA plus the gateway (`docker compose -f docker/compose.yaml up opa` and `uv run mcpgw serve`).
2. With `agent-sample-lab` credentials in the environment: `uv run python examples/agent_client.py` lists `mslearn.*` tools and prints a non-empty result.
3. With `agent-noaccess-lab` credentials: zero tools, and a call is denied naming `mcpgw.role_required`.
4. Check the gateway's stdout: one audit JSON line per request, no token text.


## Conformance matrix (M5)

Needs Node.js 22. Install the pinned server once, then run the marked tests:

```
cd docker/stdio-servers/everything && npm ci --omit=dev --ignore-scripts
uv run pytest -m conformance tests/conformance
```

Results and scope: `docs/conformance-matrix.md`.
