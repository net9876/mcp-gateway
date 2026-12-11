# ADR 0001: Stack and pinned versions

- Status: accepted (M0)
- Date: 2026-12-10
- Requirements: NFR-MAINT-001, NFR-MAINT-003

## Context

The brief (§2.1) asks to re-verify versions before pinning. Checked on PyPI, GitHub releases and npm on 2026-12-10.

## Decision

| Component | Version | Notes |
|---|---|---|
| Python | 3.12+ (CI: 3.12, 3.13; image: 3.12-slim) | Local dev also works on 3.14 |
| `mcp` (official Python SDK) | 2.3.0 (`>=2.3,<3`) | Serves 2026-07-28 and 2025-era clients; client `mode="auto"` probes `server/discover` and falls back to `initialize` |
| `mcp-types` | 2.3.0 (via `mcp`) | |
| `httpx2` | 2.18.x | The SDK's HTTP client library; the gateway uses it for egress and OPA so there is one HTTP stack |
| Starlette / uvicorn | 1.10 / 0.56 | ASGI app comes from the SDK (`Server.streamable_http_app`) |
| PyJWT (+crypto) | 2.15 | RS256 only |
| pydantic / pydantic-settings | 2.14 / 2.16 | |
| OPA | 1.23.2 (compose, CI `setup-opa`) | Rego v1 syntax |
| server-everything | 2.4.1 (npm) | Conformance fixture; pin image digest before M5 |
| Terraform | 1.15.x, `azurerm ~> 4.x` (M4) | Same major as MiniBank |
| uv | 0.13.x | `uv.lock` committed |

Tooling: ruff (lint + format), **pyright** (strict on `identity/`, `policy/`, `audit/`) instead of the mypy named in NFR-MAINT-001, following the architecture recommendation: it is faster, and the SDK ships pyright-clean types. Tests use pytest with the **anyio** plugin (not pytest-asyncio): the SDK's task groups must be entered and exited in the same task, which anyio's fixture runner guarantees.

The CLI uses stdlib `argparse` in M1 (two commands). Switch to typer when the M2 manifest/approve/suspend commands land, if the command count justifies the dependency.

## Consequences

Dependabot/renovate is not set up yet; versions are re-checked at each milestone start and recorded here.
