# ADR 0012: Audit hash chain in PostgreSQL and daily WORM export

- Status: accepted (M6e). Part 1: chain and verification. Part 2: daily export to an immutable blob container.
- Date: 2026-12-12
- Requirements: AUD-003; acceptance criterion 7 (requirements §11)
- Related: architecture §8 and the R1 simplification "Event Hubs audit stream" (§13); ADR 0008 (lab destroy/redeploy)

## Context

AUD-003 requires tamper-evident audit records: an append-only store, hash chaining or signed batches, and immutable storage. Until now each replica wrote audit events as JSON lines to stdout, and Container Apps shipped them to Log Analytics. Anyone who could change Log Analytics or the database could change a record without trace. The R1 plan (architecture §13) keeps the chain in PostgreSQL and exports it once a day to a WORM container; there is no Event Hubs.

## Decision

### Chain (part 1)

- **One chain shared by all replicas**, in table `audit_record`: `seq` (no gaps), `recorded_at`, `instance`, `line`, and `hash = SHA-256(previous hash + "\n" + line)`. The first link's previous hash is 64 zeros. `line` is the exact JSON line written to stdout, so a record found in Log Analytics can be hashed and matched. Each event now carries an `event_id` to find it.
- **Stdout first, chain shortly after.** `ChainedSink` writes the line to stdout at once and queues it. `AuditChainWriter` (one per replica) appends queued lines in batches (default every 1 s, up to 500 lines) in one transaction. It locks the single row of `audit_chain_head`, and `seq` is the primary key, so two replicas can never fork the chain. The request path never waits for the database.
- **The chain head goes to a second store.** After each batch the writer prints a segment line `mcpgw.audit-segment/1` with `first_seq`, `last_seq` and `hash` to stdout, and so to Log Analytics. Someone who rewrites the database must also recompute every later hash, and the result no longer matches the heads already in Log Analytics. `mcpgw audit verify --anchor SEQ:HASH` checks that.
- **Append-only in PostgreSQL**: a trigger refuses UPDATE, DELETE and TRUNCATE on `audit_record`. The table owner can still drop the trigger, but that is DDL, which shows in the server logs, and it does not get past the anchors.
- **No silent loss.** If the database is down, lines wait in memory and are retried in order. Above `MCPGW_AUDIT_CHAIN_MAX_PENDING` (default 100,000) new lines are only counted; the next batch starts with an `mcpgw.audit-gap/1` record that says how many are missing. Those lines are still in stdout.
- **Verification**: `mcpgw audit verify [--from-seq N] [--anchor SEQ:HASH ...] [--export URL]` recomputes the chain up to the head it reads first and exits 1 on the first gap, changed record or anchor mismatch.

### Daily export (part 2)

- **Job.** A Container Apps job (`caj-mcpgw-audit-export`, 00:30 UTC) runs `mcpgw audit export`. It exports every record not yet exported that was appended before 00:00 UTC, as one contiguous range: up to the newest record before the cutoff, so a little clock skew between replicas cannot leave a hole.
- **Two write-once blobs per run** in the `audit` container:
  - `segments/<first_seq>-<last_seq>.jsonl`: one record per line (`seq`, `recorded_at`, `instance`, `line`, `hash`);
  - `manifests/<last_seq>.json` (`mcpgw.audit-export/1`): the range, `prev_hash` (the hash before the first record), `last_hash`, the segment name and its SHA-256, the cutoff and the time of export.
  - Seq numbers are zero-padded to 12 digits, so names sort in chain order.
- **Each export continues the last one.** Before writing, the job checks that the database still has the last manifest's `last_hash` at its `last_seq`, and recomputes every record it exports. A database chain rewritten after an export therefore stops the export (exit 1) instead of being archived.
- **Write-once twice over.** Every write uses `If-None-Match: *`, so the job never overwrites a blob. The container also has a time-based retention policy (`audit_retention_days`, default 30): while retained, nobody can change or delete a blob, whatever their role. A run that stopped between its two writes is finished by the next run, which accepts the existing segment only if its bytes are identical.
- **Checks.**
  - `mcpgw audit verify-export [URL]` recomputes the whole export from the genesis hash, without the database: manifest continuity, segment SHA-256 and every record's hash.
  - `mcpgw audit verify --export URL` checks the database against every manifest head.
  - The job's JSON result also goes to Log Analytics.
- **Access.** Entra only. The gateway's identity gets Storage Blob Data Contributor on the container and nothing on the account. The deployer gets Storage Blob Data Reader for `verify-export`. The export talks to the Blob REST API directly (`httpx2` plus an Entra token), with no new dependency.

## Consequences

- Each replica adds one small transaction per second while there is traffic; calls do not wait for it.
- Lines still in memory are lost if a replica is killed before its next flush (up to about 1 s, or longer while the database is down). Stdout still has them. Durable buffering and failing closed for T2–T3 tools (AUD-008) are not part of this change.
- The export holds one day's records in memory. That is fine at lab volume; at production volume the job would stream the segment as blocks.
- The chain in PostgreSQL still grows without limit. A purge may remove only exported and verified records and must keep the head; it is not built yet.
- **Lab shortcuts (DEC-08), with what production does instead:**

  | Lab | Production |
  |---|---|
  | The retention policy stays **unlocked**, so `lab-destroy` can delete the account. A container with blobs cannot be deleted even then, so `lab-destroy` drops the container from Terraform state and lets it go with the account. | Lock the policy. |
  | Account keys stay **enabled**, because the azurerm provider reads queue properties through the data plane; with keys off, the first apply fails. Nothing uses the keys. | Disable keys and set `storage_use_azuread`, with data roles granted before the account is read. |
  | Public network access. | A private endpoint. |

- Everything is lost on `lab-destroy`, as before: the database (with the chain) and now the export account too. A new deploy starts a new chain at seq 1 and a new, empty export.
