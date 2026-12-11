<#
.SYNOPSIS
  Start the lab after lab-stop.ps1 and wait until the gateway answers.
#>
param(
  [int] $DataplaneMaxReplicas = 3
)
. "$PSScriptRoot/lab-common.ps1"
Initialize-LabTerraform
$lab = Get-LabOutputs
$state = az postgres flexible-server show -g $lab.resource_group -n $lab.postgres_server --query state -o tsv
if ($state -ne 'Ready') { az postgres flexible-server start -g $lab.resource_group -n $lab.postgres_server -o none }
az containerapp update -g $lab.resource_group -n $lab.dataplane_app --max-replicas $DataplaneMaxReplicas -o none
Wait-GatewayHealthy (terraform -chdir="$TfDir" output -raw gateway_url)
