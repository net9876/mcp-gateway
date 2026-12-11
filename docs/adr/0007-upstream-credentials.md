# ADR 0007: Upstream credentials and the secret store

- Status: accepted (M3)
- Date: 2026-12-11
- Requirements: IDN-003, SEC-002

## Context

GitHub MCP is the first upstream that needs a credential. The agent's token must never reach an upstream (IDN-003); the upstream credential must never reach an agent, a log or the audit stream (SEC-002).

## Decision

- **Manifest declares a reference, never a value.** `credential: {mode, secret, header}` with modes `none`, `bearer` and `api-key`; `secret` is a secret *name*. Static non-secret headers go in `upstream_headers` (for GitHub: `X-MCP-Readonly`, `X-MCP-Toolsets`). Validation rejects credential and protocol headers (`Authorization`, `Cookie`, `Mcp-*`, the credential's own header) in `upstream_headers`, so a value cannot be smuggled in through review.
- **`SecretStore` port** with two adapters: Azure Key Vault (REST API 7.5, Entra token from the gateway's user-assigned managed identity, or `DefaultAzureCredential` on a developer machine) and environment variables `MCPGW_SECRET_<NAME>` for local runs. Key Vault is used whenever `MCPGW_KEY_VAULT_URL` is set. The Key Vault adapter calls the REST API with the gateway's HTTP client and `azure-identity` for the token, avoiding the async Azure SDK and its extra HTTP stack.
- **In memory only, briefly.** Values are cached for `MCPGW_SECRET_CACHE_SECONDS` (300). If the upstream answers 401, the cached value is dropped and the request retried once with a fresh read, so rotation in Key Vault needs no restart.
- **Applied at the last step.** An `httpx` auth flow on the upstream's own HTTP client sets the header and marks the request; the egress transport still deletes any `Authorization` header it did not mark (defence in depth from M1). Redirects are never followed, so the credential is only sent to the declared host.
- Errors name the secret, never its value; audit events carry no headers.

## Consequences

- Only "gateway as itself" credentials in R1. Token exchange / OBO and per-user OAuth (IDN-003's other modes) come with user identity in R2.
- The Key Vault, the secret and the managed identity's `Key Vault Secrets User` role are deployed in M4 (Azure lab). Until then the adapter is covered by tests against a mock Key Vault, and local runs use `MCPGW_SECRET_*`.
