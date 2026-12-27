# Onboarding evidence bundles (ONB-008)

One JSON file per onboarded server, kept in Git next to the manifest change that approves the server. A bundle is the procedure's record (onboarding procedure §12) of the server version that was approved:

- the manifest, its hash and every manifest version the registry has seen;
- the intake probe: protocol revision, server info, latency;
- the tool inventory: definition hash, pin hash, pin status, annotations and SEC-004 findings per tool;
- the registry's admin audit rows for the server and its tools (who created it, changed it, flagged a tool);
- references to evidence kept elsewhere: image digest, the CI run with the vulnerability scan, the SBOM artifact, and the approving pull request.

## How a bundle is made

In the lab the registry database is reachable only from inside the gateway, so the commands run there:

```powershell
az containerapp exec -g <resource group> -n ca-mcpgw-dataplane --container gateway --command "mcpgw probe <alias> --pins"
az containerapp exec -g <resource group> -n ca-mcpgw-dataplane --container gateway --command "mcpgw evidence <alias> --ref image=<repo@digest> --ref scan=<CI run URL> --ref sbom=<artifact name> --ref approval=<PR URL>"
```

The first records the probe and tool inventory (the gateway sets `MCPGW_DATABASE_URL`) and prints the `pinned_tools` block. The second prints the bundle, which is saved here as `<alias>.json`. Bundles hold no secrets: manifests carry secret names, never values.

## Procedure for the internal servers (M6g)

1. Manifest in `sandbox` state, image built, scanned and given an SBOM in CI, app deployed (test agents only).
2. Probe and evidence bundle from the gateway; findings and scan results reviewed.
3. A submission pull request pins the tools, sets `lifecycle: pending-approval` and adds the bundle; its URL goes into the bundle's references. Once it is deployed, nobody reaches the server (not even test agents), so the definitions under review cannot change in use.
4. An approval pull request sets `lifecycle: approved`. The registry allows no jump from `sandbox` to `approved`, so approval is always this separate change; the owner's approval of it is the approval record. Access is then by grants, with pins enforced.

For the MiniBank copies: submission [#34](https://github.com/net9876/mcp-gateway/pull/34), approval in the pull request that changed this line.

## Bundles in this folder

| Server | Tier | Taken | State in the bundle |
|---|---|---|---|
| `minibank-mcp-l2.json` | T2 | 2026-12-13 | sandbox, one tool (`get_payment`), not yet pinned, no SEC-004 findings |
| `minibank-policy-mcp.json` | T3 | 2026-12-13 | sandbox, one tool (`get_hold_policy`), not yet pinned, no SEC-004 findings |
| `minibank-payments.json` | T2 | 2026-12-27 | pending-approval, one tool (`get_payment`), pinned and matching, no SEC-004 findings |

The two MiniBank bundles were taken in the lab gateway before the submission PR was applied, so they record what the reviewer approves: each tool's `definition_hash` is the hash pinned in the manifest by that PR.

`minibank-payments` (ADR 0018) came in as `pending-approval` with its pin in the submission PR, so its bundle was taken after that PR was deployed and before the approval PR.

Known gaps, recorded rather than hidden:

- **Image provenance.** The lab image was built by `scripts/lab-deploy.ps1` (`az acr build`) from the same commit as the image the CI run scanned, so the two digests differ. The signed path, where the deploy workflow verifies the cosign signature of the exact digest it rolls out, has not run yet.
- **SBOM retention.** The SBOMs are CI artifacts, which GitHub keeps for 90 days. Long-term retention (onboarding procedure §12) needs them copied to durable storage.
- **Image references** name the repository and digest only, not the lab's registry host.
