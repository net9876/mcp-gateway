# ADR 0011: Traffic control on a shared admission store

- Status: accepted (design); implementation in M6c and M6d
- Date: 2026-12-12
- Requirements: POL-005, POL-010, POL-011, POL-012, POL-013, NFR-SCAL-001, NFR-SCAL-005, NFR-AVAIL-006, OBS-006
- Supersedes: the "per replica" consequence of ADR 0006

## Context

M3 (ADR 0006) added token buckets per agent, per agent and server, and per tool, kept in each replica's memory. The lab data plane may scale to 3 replicas, so an agent can reach 3 times a limit. Per-agent budgets, concurrency limits and circuit breaking were required (POL-005, NFR-AVAIL-004) but not specified in enough detail to build or test. A review by ChatGPT (Collab task 01M9MGWK, 2026-12-12) listed the gaps. The owner decided on 2026-12-12 to keep PostgreSQL as the shared store and add Redis only when needed.

## Decision

- **One admission check per call, all or nothing**, after OPA allows it: token buckets (burst and sustained rate) and hard quotas in fixed UTC hour and day windows, over the gateway, agent, agent+server, agent+server+tool, server and destructive-tool scopes. A refusal debits nothing. Admitted calls count even if the upstream fails. Tools may carry a weight.
- **An `AdmissionStore` port** with memory, PostgreSQL and (R2) Redis back ends. PostgreSQL does the check in one transaction with rows locked in sorted key order; buckets use GCRA (one timestamp per key). The memory store is refused at startup when more than one replica is configured.
- **Concurrency leases** with request ID and TTL, released idempotently; no queue.
- **Fail closed** when the store is down (`-32007`) for quotas, concurrency and destructive tools; opt-in, audited degraded mode for other calls.
- **Circuit breaker per upstream**, per replica in R1. It counts transport failures, timeouts, 5xx and 429 only, and stays separate from governance suspension.
- **Errors**: `-32004` with `policy_id`, `scope`, `limit`, `retry_after_seconds`, `request_id`; HTTP 429 + `Retry-After` only before MCP parsing.

## Alternatives

- **Redis now:** the fastest store and the R2 path, but a new paid resource that lab load does not need (owner decision).
- **Cap the data plane at one replica and keep in-process limits:** honest but removes horizontal scaling; kept only as the guard for the memory store.
- **Rolling windows:** smoother, but harder to explain and to recover after failover; fixed UTC windows are simple and auditable.
- **Queueing excess calls:** hides overload and needs deadlines and fairness; refusing at once is simpler and predictable.

## Consequences

- Each `tools/call` adds one PostgreSQL round trip and a short row lock. Latency is measured in M6c and reported against NFR-PERF-001. If it is too slow, the trigger for Redis in architecture §10.4 applies.
- Gateway-wide limits are approximate (per-replica share). Per-agent caps are exact.
- A crashed replica's leases block slots until their TTL expires; the upstream may still be running.
- Per-task budgets, tenant/user/client scopes, adaptive throttling and multi-region consistency are R2/R3.
