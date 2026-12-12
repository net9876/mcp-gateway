# ADR 0008: Azure lab deployment

- Status: accepted (M4)
- Date: 2026-12-11
- Requirements: DEC-08 (destroy and redeploy), DEC-11 (cost estimate before budget)

## Decision

- **Terraform owns every gateway resource and nothing else.** `rg-minibank-lab` and MiniBank's Log Analytics workspace are read through data sources. All gateway resources are tagged `component=mcp-gateway`. `modules/lab_platform` takes `create_resource_group` and an optional workspace, so `envs/example` deploys into an empty subscription.
- **One image, two roles.** `MCPGW_ROLE=dataplane` serves `/mcp` (external ingress, OPA as a sidecar on loopback). `MCPGW_ROLE=controlplane` serves the admin API and runs the drift monitor (internal ingress). Both run migrations and apply `registry/` at start-up under the advisory lock (ADR 0005), so start order does not matter.
- **No passwords.** PostgreSQL allows Entra sign-in only. The gateway's user-assigned managed identity signs in with a fresh token per connection, Key Vault uses RBAC, and ACR pulls use the identity. In the lab the identity is an Entra admin of its own server, because it runs migrations; production would split a migration identity from a runtime identity with DML rights only.
- **Lab network trade-offs** (architecture §10.4):
  - PostgreSQL and Key Vault have public endpoints, with Entra-only access. Azure services are allowed through the PostgreSQL firewall, and operator IPs are optional.
  - The data plane can be limited to known agent IPs (`allowed_ip_ranges`).
  - There are no private endpoints or VNet.
- **Images are built in ACR** (`az acr build`), so neither the deployer nor CI needs Docker. `lab-deploy.ps1` creates the registry first, builds, then applies the rest.
- **Deploy workflow is not infrastructure.** `deploy-lab` (manual, environment `lab` with a required reviewer) signs in by GitHub OIDC as `mcpgw-deploy-github`. It holds Contributor on the gateway's ACR and two gateway apps only, plus Reader on their environment. It builds images and rolls out revisions. It cannot touch the resource group or anything else in it. Terraform ignores image changes after creation, so a later `terraform apply` does not roll back a deploy.
- **Destroy and redeploy (DEC-08).** `lab-destroy.ps1` removes the runtime, keeping the Entra apps unless `-IncludeEntra`. The Key Vault is purged on destroy, because purge protection is off in the lab. `lab-deploy.ps1` rebuilds everything, the database from `registry/` in the image, and Key Vault secrets from the git-ignored `.env`. Lost on purpose: suspensions, admin audit, the audit hash chain and its daily export (the export account's retention policy is unlocked in the lab, ADR 0012).
- **Stop and start.** `lab-stop.ps1` stops PostgreSQL and scales every app to zero. `lab-start.ps1` reverses it and waits for `/healthz`.
- **Cost.** All apps have `min_replicas = 0` by default. `docs/cost-estimate.md` prices the lab (DEC-11). The budget resource exists but is off until `budget_amount` is set.

## Consequences

- With scale-to-zero, the first request after an idle period waits for a cold start, which is several seconds. The kill switch still holds, because a starting replica loads suspensions from the database before serving.
- The control plane at min 0 replicas runs the drift monitor only while awake. Drifted tools are still hidden at list time by the data plane. Set `controlplane_min_replicas = 1` (~$12 a month idle) for continuous monitoring.
- The admin API is only reachable inside the environment. Operators use the CLI against PostgreSQL from an allowed IP, or `az containerapp exec`.
