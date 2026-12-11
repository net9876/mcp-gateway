# ADR 0003: Manifest format and egress checks

- Status: accepted (M2)
- Date: 2026-12-11
- Requirements: REG-001, REG-003, REG-011, SEC-003, SEC-006

## Context

The onboarding procedure (§7.1) defines a manifest as the official MCP Registry `server.json` plus a governance block in `_meta` under our own reverse-DNS namespace. The implementation brief names that namespace `bank.minibank/gateway`, while DEC-05 requires nothing deployment-specific in code. The current official schema is `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json` (checked 2026-12-11). The official registry repository publishes no SPDX license, so we do not copy its schema into this repository.

## Decision

- A manifest is a `server.json` document (YAML or JSON) in `registry/servers/`. `src/mcpgw/registry/schemas/server-manifest.schema.json` constrains the `server.json` fields the gateway uses (`name`, `description`, `version`, `remotes`) with the same rules as the official 2025-12-11 schema; other `server.json` fields are allowed and ignored.
- The governance block is `_meta[<namespace>]`, validated by `gateway-meta.schema.json`. The namespace is configuration (`MCPGW_GOVERNANCE_NAMESPACE`), default `io.github.net9876.mcpgw/gateway`. A deployment that wants `bank.minibank/gateway` sets the variable and uses that key in its manifests.
- `lifecycle` in Git is the desired state (`draft` … `retired`). `suspended` is runtime-only state set by the kill switch, so it is not a valid manifest value.
- Egress (SEC-003, REG-011), checked twice:
  1. **At validation** (`mcpgw manifest validate`, CI, gateway start): every remote's host must be in `egress_hosts`; IP literals and names are classified by `dataplane/netpolicy.py`. Link-local (incl. `169.254.169.254`), Azure WireServer `168.63.129.16`, other cloud metadata endpoints, reserved and multicast ranges are always refused. Private, loopback and CGNAT ranges need `private_network: true`, which third-party servers may not set. Plain `http` is allowed only with `private_network`.
  2. **At connect time**: the outbound transport resolves the host before every request and applies the same rules to every resolved address. Redirects are not followed and proxy environment variables are ignored.

## Consequences

- A manifest pointing at a metadata endpoint or an undeclared host fails CI (`registry.yml` workflow) and gateway start-up.
- DNS rebinding window: the check resolves the name and the HTTP transport resolves it again to connect. Closing it means pinning the connection to the checked address with a custom network backend; tracked for M6 hardening. Lab egress should additionally be limited at the network layer (architecture §10.4).
- Legacy SSE remotes are accepted by the schema but not routed until M5.
