# Shared helpers for the lab-*.ps1 scripts (dot-sourced). Needs: az (signed in),
# terraform, and infra/terraform/envs/minibank-lab/backend.local.hcl.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$Root = Split-Path -Parent $PSScriptRoot
$TfDir = Join-Path $Root 'infra/terraform/envs/minibank-lab'

function Initialize-LabTerraform {
  terraform "-chdir=$TfDir" init '-backend-config=backend.local.hcl' '-input=false' | Out-Null
}

function Get-LabOutputs {
  $json = terraform "-chdir=$TfDir" output -json lab
  if (-not $json) { throw 'no lab outputs: is the lab deployed? run scripts/lab-deploy.ps1' }
  return $json | ConvertFrom-Json
}

function Get-DotEnvValue([string] $Name) {
  $file = Join-Path $Root '.env'
  if (-not (Test-Path $file)) { return $null }
  foreach ($line in Get-Content $file) {
    if ($line -match "^\s*$([regex]::Escape($Name))\s*=\s*(.*)\s*$") {
      $v = $Matches[1].Trim().Trim('"').Trim("'")
      if ($v) { return $v }
    }
  }
  return $null
}

function Wait-GatewayHealthy([string] $Url, [int] $Seconds = 300) {
  $health = $Url -replace '/mcp$', '/healthz'
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) {
    try {
      if ((Invoke-WebRequest -Uri $health -TimeoutSec 20 -SkipHttpErrorCheck).StatusCode -eq 200) {
        Write-Host "healthy: $health"
        return
      }
    } catch { }
    Start-Sleep -Seconds 10
  }
  throw "gateway not healthy after $Seconds s: $health"
}
