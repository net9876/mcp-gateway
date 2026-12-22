# ADR 0004: Registry database

- Status: accepted (M2)
- Date: 2026-12-11
- Requirements: REG-001, REG-010, LIFE-001, AUD-002

## Context

M2 needs a registry store shared by all gateway replicas, with history and an admin audit, rebuilt from Git after `terraform destroy` (DEC-08). The brief names PostgreSQL with SQLAlchemy 2 (async) and Alembic.

## Decision

- **PostgreSQL in deployments** (`postgresql+asyncpg://…`), **SQLite in local tests** (`sqlite+aiosqlite://…`). Only portable column types are used (JSON, timezone-aware timestamps). CI runs the store tests on both, PostgreSQL 18 as a service container.
- **One hand-written Alembic migration per schema change**, run by `mcpgw db upgrade`. A test compares the migrated schema with the models (`compare_metadata`) so they cannot drift.
- **Git is the source of truth; the database is a cache plus runtime state.** `mcpgw manifest apply --all` validates the whole registry, then makes the database match it in one transaction. It is idempotent: an unchanged registry writes nothing, adds no audit rows and keeps the registry generation. Tool inventory, suspensions and the admin audit are runtime state that Git does not hold.
- **Lifecycle in Git, rules in the apply step.** A manifest's `lifecycle` may only move along the allowed transitions (`draft → sandbox → pending-approval → approved → deprecated → retired`, with the backward steps listed in `store/apply.py`). A server that is new to the database may start in any state, so a rebuild after destroy works. A removed manifest retires its server (the record and history stay; it may come back, ADR 0017); a removed agent is deleted. Role gating of transitions is the Git review itself (CODEOWNERS on `registry/`) plus the admin API role `Mcp.Admin` (M2d).
- **Admin audit** (`admin_audit`): actor, action, target, before and after state, for every change made by apply and, from M2d, by the admin API and kill switch.
- **Agent client IDs are not stored as values when the manifest names an environment variable** (`client_id_env`); the gateway resolves them at load time, so the database stays tenant-neutral.
- **Propagation**: `registry_state.generation` increases with every change. Replicas poll it (M2d); this works on both databases and needs no long-lived `LISTEN` connection.

## Consequences

- The data plane still reads the file registry in this PR; M2d switches it to the database with periodic refresh.
- Concurrent applies are serialised by the database transaction; the loser fails on a unique constraint and can be re-run.
