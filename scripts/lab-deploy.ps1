<#
.SYNOPSIS
  Deploy (or redeploy after lab-destroy) the gateway to the Azure lab (DEC-08).
  1. creates the container registry and builds the images in it (no local Docker needed)
  2. applies the rest of the Terraform (shows the plan and asks, unless -AutoApprove)
  3. restores upstream secrets into Key Vault from the git-ignored .env
  4. rolls the apps to the new images and waits until the gateway is healthy
  The registry content comes from the image (registry/ in Git); the database is rebuilt
  from it at start-up.
.EXAMPLE
  ./scripts/lab-deploy.ps1
#>
param(
  [string] $ImageTag = (git rev-parse --short=12 HEAD),
  [switch] $AutoApprove
)
. "$PSScriptRoot/lab-common.ps1"
[string[]] $approve = @(); if ($AutoApprove) { $approve = @('-auto-approve') }
Initialize-LabTerraform

Write-Host "== 1/4 container registry and images ($ImageTag)"
terraform "-chdir=$TfDir" apply '-input=false' @approve `
  '-target=module.lab.azurerm_container_registry.this' "-var=image_tag=$ImageTag"
$acr = az acr list --query "[?tags.component=='mcp-gateway' && starts_with(name, 'acrmcpgw')].name | [0]" -o tsv
if (-not $acr) { throw 'gateway container registry not found' }
az acr build -r $acr -t "mcpgw:$ImageTag" --build-arg "REGISTRY_RELEASE=$(git -C $Root log -1 --format=%ct)" -f docker/Dockerfile $Root --no-logs -o none
az acr build -r $acr -t "mcpgw-opa:$ImageTag" -f docker/opa.Dockerfile $Root --no-logs -o none
az acr build -r $acr -t "mcpgw-stdio-everything:$ImageTag" -f docker/stdio-host.Dockerfile $Root --no-logs -o none
az acr build -r $acr -t "mcpgw-everything:$ImageTag" -f docker/everything.Dockerfile $Root --no-logs -o none
$servers = @('minibank-mcp-l2', 'minibank-policy-mcp')  # M6g: internal servers (servers/)
if (Select-String -Path (Join-Path $TfDir 'terraform.tfvars') -Pattern '^\s*user_identity\s*=' -Quiet) { $servers += 'minibank-payments' }  # ADR 0018
foreach ($s in $servers) {
  az acr build -r $acr -t "mcpgw-${s}:$ImageTag" -f "docker/$s.Dockerfile" $Root --no-logs -o none
}

Write-Host '== 2/4 infrastructure'
terraform "-chdir=$TfDir" apply '-input=false' @approve "-var=image_tag=$ImageTag"
$lab = Get-LabOutputs
$url = terraform "-chdir=$TfDir" output -raw gateway_url

Write-Host '== 3/4 upstream secrets'
$pat = Get-DotEnvValue 'MCPGW_SECRET_GITHUB_PAT'
if ($pat) {
  # Through a temporary file, so the value is never on a command line.
  $tmp = New-TemporaryFile
  try {
    Set-Content -Path $tmp -Value $pat -NoNewline -Encoding utf8NoBOM
    az keyvault secret set --vault-name $lab.key_vault_name --name github-pat --file $tmp --encoding utf-8 -o none
    Write-Host 'github-pat stored in Key Vault'
  } finally { Remove-Item $tmp -Force }
} else {
  Write-Host 'MCPGW_SECRET_GITHUB_PAT not in .env: GitHub tools stay unavailable'
}

Write-Host '== 4/4 roll out and check'
$server = "$($lab.acr_login_server)"
az containerapp update -g $lab.resource_group -n $lab.dataplane_app --container-name gateway --image "$server/mcpgw:$ImageTag" -o none
az containerapp update -g $lab.resource_group -n $lab.dataplane_app --container-name opa --image "$server/mcpgw-opa:$ImageTag" -o none
az containerapp update -g $lab.resource_group -n $lab.controlplane_app --container-name gateway --image "$server/mcpgw:$ImageTag" -o none
az containerapp update -g $lab.resource_group -n everything-stdio --container-name stdio-host --image "$server/mcpgw-stdio-everything:$ImageTag" -o none
az containerapp update -g $lab.resource_group -n everything --container-name everything --image "$server/mcpgw-everything:$ImageTag" -o none
foreach ($s in $servers) {
  az containerapp update -g $lab.resource_group -n "mcpgw-$s" --container-name server --image "$server/mcpgw-${s}:$ImageTag" -o none
}
az containerapp job update -g $lab.resource_group -n $lab.audit_export_job --container-name export --image "$server/mcpgw:$ImageTag" -o none
Wait-GatewayHealthy $url
Write-Host "gateway: $url"
