<#
.SYNOPSIS
  Destroy the gateway's Azure runtime (DEC-08). MiniBank resources are never in this
  state. Entra app registrations are kept unless -IncludeEntra, so agent client IDs and
  their secrets survive a destroy/redeploy. Lost on destroy: the database (rebuilt from
  registry/ on deploy) including suspensions and admin audit, and Key Vault secrets
  (restored from .env by lab-deploy.ps1).
.EXAMPLE
  ./scripts/lab-destroy.ps1
#>
param(
  [switch] $IncludeEntra,
  [switch] $AutoApprove
)
. "$PSScriptRoot/lab-common.ps1"
[string[]] $approve = @(); if ($AutoApprove) { $approve = @('-auto-approve') }
Initialize-LabTerraform
if ($IncludeEntra) {
  terraform "-chdir=$TfDir" destroy '-input=false' @approve
} else {
  terraform "-chdir=$TfDir" destroy '-input=false' @approve `
    '-target=module.lab' '-target=module.deploy_oidc' '-target=random_string.suffix'
}
