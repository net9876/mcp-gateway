output "gateway_client_id" {
  value = azuread_application.gateway.client_id
}

output "gateway_identifier_uri" {
  value = azuread_application_identifier_uri.gateway.identifier_uri
}

output "gateway_scope" {
  description = "Scope agents request with the client-credentials grant."
  value       = "${azuread_application_identifier_uri.gateway.identifier_uri}/.default"
}

output "agent_client_ids" {
  value = merge(
    { for k, a in azuread_application.agent : k => a.client_id },
    { for k, a in var.workload_agents : k => a.client_id },
  )
}

output "user_scope" {
  description = "Scope a host requests for a user (and an agent with on-behalf-of)."
  value       = "${azuread_application_identifier_uri.gateway.identifier_uri}/${var.user_scope}"
}

output "host_client_id" {
  description = "Client ID of the public host app users sign in through; null without one."
  value       = var.host_app_name == null ? null : azuread_application.host[0].client_id
}

output "agent_user_scopes" {
  description = "Agent name => scope a host requests to hand the agent a user token."
  value       = { for k, u in azuread_application_identifier_uri.agent : k => "${u.identifier_uri}/access_as_user" }
}

output "payments_client_id" {
  description = "Audience of the payment server; null without one."
  value       = var.payments_api_name == null ? null : azuread_application.payments[0].client_id
}
