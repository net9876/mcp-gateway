# ADR 0005: Kill switch, replica propagation and admin API

- Status: accepted (M2)
- Date: 2026-12-11
- Requirements: LIFE-003, REG-010, AUD-002

## Context

LIFE-003 requires suspending a server, a tool or an agent on every gateway replica within 60 seconds; REG-010 requires registry changes to reach all instances within 30 seconds. The brief allows polling or PostgreSQL `LISTEN/NOTIFY`.

## Decision

- **Suspensions are rows** (`suspension`: kind, target, reason, actor, created/lifted). Suspending or reinstating writes the row, an `admin_audit` entry with before/after state, and bumps `registry_state.generation`, all in one transaction.
- **Polling, not `LISTEN/NOTIFY`.** Each replica reads the generation every `MCPGW_REGISTRY_REFRESH_SECONDS` (default 10 s) and reloads servers, agents and active suspensions when it moved. Polling works on PostgreSQL and SQLite, needs no long-lived connection through poolers, and 10 s leaves margin under both targets. The replica that handles an admin request reloads immediately.
- **Enforcement in the gateway, before the PDP and the upstream**: a suspended server or tool is hidden from `tools/list` and refused on `tools/call`; a suspended agent is refused on every request. The denial names policy `mcpgw.suspended`. A suspended server is also marked `suspended` in the data pushed to OPA (defence in depth).
- **Start-up rebuild (DEC-08)**: with a database configured, each replica runs migrations and `manifest apply --all` from the image's `registry/` at start-up (`MCPGW_APPLY_ON_START`, default on), serialised with a PostgreSQL advisory lock, and never with an older registry than the last one applied (ADR 0017).
- **Admin API** under `/admin/v1` (servers, suspensions, manifest apply), mounted only with a database. It uses the same Entra validation as `/mcp`; the caller must be a registered agent with the `Mcp.Admin` app role, and is recorded as `agent:<name>`. The CLI (`mcpgw suspend | reinstate | suspensions`) writes the same rows for operators with database access.
- A refresh is shielded from cancellation, so shutdown never interrupts a database call half-way.

## Consequences

- Worst-case propagation is one refresh interval plus a query; the two-replica test measures it.
- Human admins (portal, R2) will need a user-token path; today admin callers are client-credential apps with `Mcp.Admin`.
- Suspensions are runtime state: they survive restarts but not a database rebuild after destroy. That is intended for an incident tool; a permanent block belongs in the manifest (`lifecycle: retired` or a removed grant).
