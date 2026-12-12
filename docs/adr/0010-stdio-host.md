# ADR 0010: stdio servers behind a stdio host

- Status: accepted (M5c)
- Date: 2026-12-11
- Requirements: PROTO-006, SEC-008, ONB-007 (partly)

## Decision

- **One container per stdio server.** The image `docker/stdio-host.Dockerfile` holds the gateway package (for `mcpgw stdio-host`), Node.js, and one MCP server, installed at build time with `npm ci` from a committed `package-lock.json` (`docker/stdio-servers/<server>/`). Every dependency is pinned with its integrity hash, and the container needs no package registry at run time.
- **`mcpgw stdio-host`** starts the server once, keeps the stdio connection, and serves it over Streamable HTTP (stateless, so 2026-07-28 and 2025-era callers both work) on port 8080. It forwards `tools/list` and `tools/call`; other features wait for PROTO-009 R2.
- **The gateway treats it like any other upstream.** The manifest (`registry/servers/everything-stdio.yaml`) points at `http://everything-stdio/mcp` and marks it `private_network`. Identity, policy, pinning, limits and audit all stay in the gateway.
- **Credentials:** the server process gets only the SDK's safe default environment plus the variables named in `MCPGW_STDIO_PASS_ENV`, set on the container from the platform's secret store. Client tokens never reach it.
- **Failure:** when the server stops answering (a failed call, then a failed `tools/list` probe), `/healthz` returns 503 and the host sends itself SIGTERM, so the platform restarts the container. `ping` is not used: it was removed in 2026-07-28.

## Sandboxing (SEC-008), what is enforced where

| Control | Compose / CI smoke test | Azure Container Apps (lab) |
|---|---|---|
| Non-root user | yes (UID 10001, no home) | yes (from the image) |
| Read-only root filesystem, `/tmp` tmpfs | yes | **no**: Container Apps has no setting for it |
| All capabilities dropped, no-new-privileges | yes | **no setting**; platform default |
| No host mounts | yes | yes (none configured) |
| Per-server identity | n/a | yes: `id-mcpgw-stdio-*`, AcrPull only, nothing else |
| Egress only to declared destinations | no | **no**: needs a VNet with a firewall or NSG rules (architecture §10.4 lab trade-off) |
| Ingress | compose network | internal to the environment only |

The fixture server needs no outbound network. A stdio server that handles real data must not be onboarded to the lab until egress is restricted. That belongs with the M6 hardening work, or with a VNet-integrated environment.

## Not decided here: image signing

Acceptance criterion 2 says "from a signed image". The images are built and scanned (trivy), but not signed yet. There are two options, and the owner decides:

- **cosign keyless** in GitHub Actions. This is free, but the signature is recorded in the public Sigstore transparency log under this repository's identity.
- **Notation** with a certificate in Key Vault. This keeps everything private, at the cost of a Key Vault certificate and verification at deploy time.

Verification would run in `lab-deploy` and `deploy-lab` before the rollout.
