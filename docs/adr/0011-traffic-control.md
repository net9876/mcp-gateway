# ADR 0011: Traffic control on a shared admission store

- Status: accepted; implemented in M6c (rates, quotas) and M6d (leases, breaker, ingress limit, metrics)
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

- Each `tools/call` adds one PostgreSQL transaction for admission (rows locked in key order; leases counted under those locks) and one for releasing its lease. Latency is to be measured in the lab and reported against NFR-PERF-001. If it is too slow, the trigger for Redis in architecture §10.4 applies. First lab numbers (M6h traces, 2026-12): admission ~49 ms of a ~74 ms gateway p95. The admission transaction now locks and creates its counters with one upsert, counts leases in one query and deletes expired leases only when it finds some, and pooled connections are pinged only after 30 s idle: per `tools/call`, 15 database round trips in the admission stage become 10, and 4 for the release become 3.
- Gateway-wide limits are approximate (per-replica share). Per-agent caps are exact.
- A crashed replica's leases block slots until their TTL expires; the upstream may still be running.
- Per-task budgets, tenant/user/client scopes, adaptive throttling and multi-region consistency are R2/R3.

## Implementation notes (M6d, 2026-12-12)

- Leases live in `admission_lease (counter_key, lease_id, expires_at)` (migration 0007). Each gated call gets a fresh lease ID (not the JSON-RPC ID, which clients choose). The TTL is the tool timeout plus 30 s. Release runs in a shielded `finally` block, so it also runs when the client goes away; a release that fails leaves the lease to expire.
- Concurrency scopes: per agent (`MCPGW_AGENT_MAX_CONCURRENCY`, default 16) and per server (`MCPGW_SERVER_MAX_CONCURRENCY`, default 64, tightened by manifest `limits.max_concurrency`). Per agent+tool is not implemented. A concurrency refusal is `-32004` with `policy_id` `mcpgw.concurrency_limited`.
- The breaker reads upstream HTTP statuses from an `httpx` response hook, because the SDK turns a 5xx or 429 into a generic JSON-RPC error. An open circuit refuses with `-32002` (`mcpgw.circuit_open`) before admission, so it debits nothing. Transitions are audited as `upstream/breaker`.
- The ingress limit (`MCPGW_INGRESS_RATE_PER_CLIENT`, off by default) is per replica and in memory. It keys on the socket peer, or on the right-most `X-Forwarded-For` entry when `MCPGW_TRUST_FORWARDED_FOR` is set. Its refusals are counted in metrics and not audited one by one.
- Metrics use the OpenTelemetry API (`mcpgw.admission.*`, `mcpgw.breaker.*`); the exporter is OBS-001 work (M6h, ADR 0013). Effective limits are not exported as metrics yet; refusals carry them in the audit.
- Not done: the opt-in degraded mode of NFR-SCAL-005. Today every call fails closed while the store is down.
