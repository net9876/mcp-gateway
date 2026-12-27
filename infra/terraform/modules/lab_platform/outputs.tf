output "resource_group_name" {
  value = local.rg_name
}

output "gateway_url" {
  description = "Public MCP endpoint agents use."
  value       = "https://${local.public_fqdn}/mcp"
}

output "dataplane_app" {
  value = azurerm_container_app.dataplane.name
}

output "controlplane_app" {
  value = azurerm_container_app.controlplane.name
}

# Everything deploy-lab rolls out: the deploy identity gets Contributor on each of these.
output "container_app_ids" {
  value = merge(
    {
      dataplane    = azurerm_container_app.dataplane.id
      controlplane = azurerm_container_app.controlplane.id
      stdio        = azurerm_container_app.everything_stdio.id
      everything   = azurerm_container_app.everything.id
      audit_export = azurerm_container_app_job.audit_export.id
    },
    # M6g: the gateway's copies of MiniBank's MCP servers (key: registry alias).
    { for alias, app in azurerm_container_app.minibank : alias => app.id },
  )
}

output "audit_export_job" {
  value = azurerm_container_app_job.audit_export.name
}

output "audit_export_url" {
  description = "Blob container the daily audit export writes to (mcpgw audit verify-export)."
  value       = local.audit_export_url
}

output "container_app_environment_id" {
  value = azurerm_container_app_environment.this.id
}

output "acr_name" {
  value = azurerm_container_registry.this.name
}

output "acr_id" {
  value = azurerm_container_registry.this.id
}

output "acr_login_server" {
  value = azurerm_container_registry.this.login_server
}

output "key_vault_name" {
  value = azurerm_key_vault.this.name
}

output "postgres_server_name" {
  value = azurerm_postgresql_flexible_server.this.name
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.this.fqdn
}

output "gateway_identity_name" {
  value = azurerm_user_assigned_identity.gateway.name
}

output "gateway_identity_client_id" {
  value = azurerm_user_assigned_identity.gateway.client_id
}

output "gateway_identity_principal_id" {
  value = azurerm_user_assigned_identity.gateway.principal_id
}
