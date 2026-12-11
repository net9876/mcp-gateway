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
  value = { for k, a in azuread_application.agent : k => a.client_id }
}
