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

## Image signing (decided 2026-12-12, M6b)

The owner chose **cosign keyless** over Notation with a Key Vault certificate. Notation would keep signatures private, but needs a certificate and costs more.

- The `deploy-lab` workflow builds the three images in ACR, then signs each by digest with `cosign sign` using the workflow's GitHub OIDC identity. The signature is stored next to the image in ACR and recorded in the public Sigstore log, together with the repository and workflow name.
- Before the rollout it runs `cosign verify` with the expected identity (`.github/workflows/deploy-lab.yml` in this repository, issuer `token.actions.githubusercontent.com`). The apps are then updated **by digest**, so what runs is exactly what was verified.
- Container Apps cannot check signatures when it pulls an image, so the check is the deploy gate. Anyone with push rights on ACR could still deploy an unsigned image by hand.
- `scripts/lab-deploy.ps1`, run by a person on a laptop, builds **unsigned** images: keyless signing outside Actions needs an interactive browser login. Use it for infrastructure changes and debugging. A lab state that counts for acceptance criterion 2 comes from `deploy-lab`.

Verify an image yourself:

```
cosign verify <acr>.azurecr.io/mcpgw-stdio-everything@sha256:<digest> \
  --certificate-identity https://github.com/net9876/mcp-gateway/.github/workflows/deploy-lab.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
