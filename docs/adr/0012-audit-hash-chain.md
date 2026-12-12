# ADR 0012: Audit hash chain in PostgreSQL

- Status: accepted; part 1 of M6e (chain and verification). Part 2 (daily export to an immutable blob container) is still open.
- Date: 2026-12-12
- Requirements: AUD-003; acceptance criterion 7 (requirements §11)
- Related: architecture §8 and the R1 simplification "Event Hubs audit stream" (§13)

## Context

AUD-003 requires tamper-evident audit records: an append-only store, hash chaining or signed batches, and immutable storage. Until now each replica wrote audit events as JSON lines to stdout, and Container Apps shipped them to Log Analytics. Anyone who could change Log Analytics or the database could change a record without trace. The R1 plan (architecture §13) keeps the chain in PostgreSQL and exports it once a day to a WORM container; there is no Event Hubs.

## Decision

- **One chain shared by all replicas**, in table `audit_record`: `seq` (no gaps), `recorded_at`, `instance`, `line`, and `hash = SHA-256(previous hash + "\n" + line)`. The first link's previous hash is 64 zeros. `line` is the exact JSON line written to stdout, so a record found in Log Analytics can be hashed and matched. Each event now carries an `event_id` to find it.
- **Stdout first, chain shortly after.** `ChainedSink` writes the line to stdout at once and queues it. `AuditChainWriter` (one per replica) appends queued lines in batches (default every 1 s, up to 500 lines) in one transaction. It locks the single row of `audit_chain_head`, and `seq` is the primary key, so two replicas can never fork the chain. The request path never waits for the database.
- **The chain head goes to a second store.** After each batch the writer prints a segment line `mcpgw.audit-segment/1` with `first_seq`, `last_seq` and `hash` to stdout, and so to Log Analytics. Someone who rewrites the database must also recompute every later hash, and the result no longer matches the heads already in Log Analytics. `mcpgw audit verify --anchor SEQ:HASH` checks that.
- **Append-only in PostgreSQL**: a trigger refuses UPDATE, DELETE and TRUNCATE on `audit_record`. The table owner can still drop the trigger, but that is DDL, which shows in the server logs, and it does not get past the anchors.
- **No silent loss.** If the database is down, lines wait in memory and are retried in order. Above `MCPGW_AUDIT_CHAIN_MAX_PENDING` (default 100,000) new lines are only counted; the next batch starts with an `mcpgw.audit-gap/1` record that says how many are missing. Those lines are still in stdout.
- **Verification**: `mcpgw audit verify [--from-seq N] [--anchor SEQ:HASH ...]` recomputes the chain up to the head it reads first and exits 1 on the first gap, changed record or anchor mismatch.

## Consequences

- Each replica adds one small transaction per second while there is traffic; calls do not wait for it.
- Lines still in memory are lost if a replica is killed before its next flush (up to about 1 s, or longer while the database is down). Stdout still has them. Durable buffering and failing closed for T2–T3 tools (AUD-008) are not part of this change.
- The chain grows without limit until part 2 adds export and a retention rule. A purge then has to remove only exported, verified records and keep the head.
- Part 2: a daily job exports each day's records with a manifest (first/last seq, last hash, SHA-256 of the file) to a blob container with a time-based retention policy, and `verify` accepts the manifest as an anchor. This needs Terraform (storage account, container, scheduled job), so it comes as a separate change with its own apply.
