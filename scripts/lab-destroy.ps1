<#
.SYNOPSIS
  Destroy the gateway's Azure runtime (DEC-08). MiniBank resources are never in this
  state. Entra app registrations are kept unless -IncludeEntra, so agent client IDs and
  their secrets survive a destroy/redeploy. Lost on destroy: the database (rebuilt from
  registry/ on deploy) including suspensions, admin audit and the audit hash chain, the
  audit export storage account (its retention policy is unlocked in the lab), and Key
  Vault secrets (restored from .env by lab-deploy.ps1).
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
# The database and Entra admins are children of the PostgreSQL server and are deleted
# with it. Deleting them one by one first is slow and fails on the Azure side
# (connection reset / polling deadline), so they are dropped from state instead.
# The audit export container cannot be deleted while it holds blobs, even with its
# retention policy unlocked; the storage account can (ADR 0012). So the container and
# its policy are dropped from state too and go with the account.
$children = terraform "-chdir=$TfDir" state list |
  Where-Object {
    $_ -match '^module\.lab\.azurerm_postgresql_flexible_server_(database|active_directory_administrator)\.' -or
    $_ -match '^module\.lab\.azurerm_storage_container(_immutability_policy)?\.audit$'
  }
foreach ($c in $children) { terraform "-chdir=$TfDir" state rm $c | Out-Null }
if ($IncludeEntra) {
  terraform "-chdir=$TfDir" destroy '-input=false' @approve
} else {
  terraform "-chdir=$TfDir" destroy '-input=false' @approve `
    '-target=module.lab' '-target=module.deploy_oidc' '-target=random_string.suffix'
}
