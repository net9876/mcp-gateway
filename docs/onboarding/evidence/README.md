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
3. A pull request pins the tools, sets `lifecycle: approved` and adds the bundle. The owner's approval of that pull request is the approval record; its URL goes into the bundle's references.
