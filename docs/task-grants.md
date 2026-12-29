# Task grants on tool calls: rollout and operations

Decision and diagram: [ADR 0019](adr/0019-task-grants-on-tool-calls.md). This is MCP Gateway's part; the task policy, the order across both repositories and the smoke test are in A2A Gateway's `docs/multi-hop.md`. Off until `grant_authority` is set: the three task agents are then refused, nobody else notices.

| Setting | Meaning |
|---|---|
| `MCPGW_GRANT_AUTHORITY_URL` | The A2A gateway's `/v1/grants/authorize` |
| `MCPGW_GRANT_AUTHORITY_SCOPE` | Scope of this gateway's own token for it (managed identity, role `A2a.Grants` there). Required with the URL |

## Steps (each needs the owner's approval)

1. Merge, run `mcpgw db upgrade` as for every release (migration `0014`, one column), and run `deploy-lab`. It also updates the payment server, which has a new tool.
2. Compare the pin of `get_risk_signals` with `mcpgw probe minibank-payments --pins`. A different pin blocks only that tool.
3. After step 2 of the A2A Gateway's guide, take `terraform output multi_hop` there and add to `terraform.tfvars` here:
   ```hcl
   workload_agents = {
     # ... the existing entries stay
     agent-payment-lead     = { client_id = "<client id>", on_behalf_of = true }
     agent-fraud-check      = { client_id = "<client id>", on_behalf_of = true }
     agent-compliance-check = { client_id = "<client id>", on_behalf_of = true }
   }
   user_identity = {
     # ... the existing entries stay
     grant_authority = { url = "https://<a2a gateway>/v1/grants/authorize", scope = "api://<app id>/.default" }
   }
   ```
4. Run `./scripts/lab-deploy.ps1` and read the plan: consent and scope for three agents, five new settings on the gateway apps. No new app.

## Smoke test

- The test in A2A Gateway's `docs/multi-hop.md`.
- The single-hop question ("Why is PAY-1042 on hold?" to `payment-hold-user`) and `agent-sample-lab` still work.
- The audit has `task_grant` with grant, holder, task and resource for each tool call, and no argument values.

**Azure result, 2026-12-29:** the two-user test passed. Three agents each made one tool call under one task, all confirmed by the A2A Gateway; the user without access got nothing. The single-hop question and `agent-sample-lab` were not repeated after this rollout. Details, and what was checked locally only: A2A Gateway `docs/multi-hop.md`.

## Refusals

| Reason | Meaning |
|---|---|
| `grant_missing` | the agent requires a grant and sent limits without one |
| `argument '…' is outside this grant` | other payment, other reason code, or an unnamed argument |
| `grant_revoked`, `grant_expired`, `grant_suspended`, `policy_changed` | the task has ended |
| `budget_exhausted`, `retries_exhausted`, `call_reused` | limits of the task |
| `grant_authority_unavailable`, `grant_authority_not_configured` | no answer, so no call |

## Rollback

- **At once:** `mcpgw suspend agent agent-payment-lead --reason "…"`.
- **Remove:** take out the three agents and `grant_authority`, apply.
- **Older image:** it cannot read `requires_grant`; downgrade the database to `0013` first if that image migrates at start.
