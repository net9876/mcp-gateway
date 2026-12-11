<#
.SYNOPSIS
  Lab only: create a short-lived client secret for an agent app and print it once.
  The secret never enters Terraform state or the repo. Store it in your git-ignored
  .env (AGENT_CLIENT_SECRET) or, from M4, in Key Vault. Prefer certificates elsewhere.
.EXAMPLE
  ./scripts/new-agent-secret.ps1 -ClientId <agent-client-id> -Days 7
#>
param(
  [Parameter(Mandatory)] [string] $ClientId,
  [int] $Days = 7
)
$ErrorActionPreference = 'Stop'
$end = (Get-Date).ToUniversalTime().AddDays($Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
$secret = az ad app credential reset --id $ClientId --append --display-name "mcpgw-lab $(Get-Date -Format yyyyMMdd)" --end-date $end --query password -o tsv
if (-not $secret) { throw 'credential reset failed' }
Write-Host "Secret for $ClientId (expires $end). Shown once; put it in .env as AGENT_CLIENT_SECRET:"
Write-Output $secret
