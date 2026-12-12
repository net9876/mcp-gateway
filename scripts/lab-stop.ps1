<#
.SYNOPSIS
  Stop the lab to save cost (criterion 9): PostgreSQL stopped, every gateway app scaled
  to zero. Nothing is deleted. Azure restarts a stopped PostgreSQL server after 7 days;
  run this again then, or destroy.
#>
. "$PSScriptRoot/lab-common.ps1"
Initialize-LabTerraform
$lab = Get-LabOutputs
foreach ($app in @($lab.dataplane_app, $lab.controlplane_app, 'everything', 'everything-stdio')) {
  az containerapp update -g $lab.resource_group -n $app --min-replicas 0 --max-replicas 1 -o none
}
az postgres flexible-server stop -g $lab.resource_group -n $lab.postgres_server -o none
Write-Host 'lab stopped (apps at zero, PostgreSQL stopped)'
