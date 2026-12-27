# Rollout: payments for signed-in users

Decision: [ADR 0018](adr/0018-user-identity-at-upstreams.md). This is MCP Gateway's part; the order across both repositories, the smoke test with two users and the chat's side are in A2A Gateway's `docs/user-identity.md`. Everything is off until `user_identity` is set. One container app is added, `mcpgw-minibank-payments`; it scales to zero.

## Before

Merging changes nothing for existing agents and users. Two things to know:

- Migration `0013` adds one column. The gateway image needs it: run `mcpgw db upgrade` as for every release.
- The next apply adds the role `Mcp.Payments.Lab`, assigned to nobody.

## Steps (each needs the owner's approval)

1. In `terraform.tfvars`, with values from A2A Gateway's `terraform output user_identity` and `a2agw delegation-key public`:
   ```hcl
   workload_agents = {
     # ... the existing entries stay
     agent-payment-hold-user = { client_id = "<agent_client_id>", on_behalf_of = true }
   }
   user_identity = {
     users             = { alice = "<object id>", bob = "<object id>" }
     payment_readers   = { "PAY-1042" = ["<object id of alice>"] }
     delegation_issuer = "<delegation_issuer>"
     delegation_keys   = { "a2agw-1" = "<public key>" }
   }
   ```
2. Run `./scripts/lab-deploy.ps1`. Read the plan: it adds the payments app and its API registration, one federated credential on the gateway's registration, role assignments and settings.
3. Set the variable `LAB_USER_IDENTITY=true` in the GitHub environment `lab`.
4. Compare the pin with `mcpgw probe minibank-payments --pins`, add the evidence bundle, and change `lifecycle` to `approved` in a reviewed pull request. Then run `deploy-lab`.

## Smoke test

- The user test in A2A Gateway's `docs/user-identity.md`.
- The sample agent (`agent-sample-lab`) must not see `minibank-payments.get_payment` in `tools/list`, and a direct call must be denied.
- In the audit, one call of user A has the user, tenant, origin `lab-chat-user` and chain ID, and no token or payment content.

## Rollback

- **At once:** `mcpgw suspend server minibank-payments --reason "…"` or `mcpgw suspend agent agent-payment-hold-user --reason "…"`.
- **Remove:** set `LAB_USER_IDENTITY=false`, take `user_identity` and the agent out of `terraform.tfvars`, and apply. Set the manifest back to `pending-approval`. The machine-only servers are not touched.
- **Older image:** it does not need the new column; downgrade the database only if that image migrates at start.
