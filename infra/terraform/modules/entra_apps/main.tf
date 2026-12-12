# Entra objects for the gateway (DEC-06): the gateway resource app with app roles, and
# one app registration + service principal per agent, with app-role assignments.
# Agent credentials are NOT created here (they would land in state); see
# scripts/new-agent-secret.ps1 for the lab and certificates for anything else.

terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }
}

locals {
  app_roles = {
    "Mcp.Tools.Read"   = "List tools the agent is granted"
    "Mcp.Tools.Invoke" = "List and call tools the agent is granted"
    "Mcp.Admin"        = "Administer the gateway (control plane)"
  }
  assignments = merge([
    for agent, cfg in var.agents : {
      for role in cfg.roles : "${agent}/${role}" => { agent = agent, role = role }
    }
  ]...)
}

resource "random_uuid" "role" {
  for_each = local.app_roles
}

resource "azuread_application" "gateway" {
  display_name     = var.gateway_app_name
  sign_in_audience = "AzureADMyOrg"
  owners           = var.owner_object_ids
  notes            = "MCP Gateway resource application (component=mcp-gateway). Managed by Terraform."

  api {
    requested_access_token_version = 2
  }

  lifecycle {
    # Managed by azuread_application_identifier_uri below; without this every apply
    # would remove api://<client-id> again (tokens for that audience would then fail).
    ignore_changes = [identifier_uris]
  }

  dynamic "app_role" {
    for_each = local.app_roles
    content {
      allowed_member_types = ["Application"]
      description          = app_role.value
      display_name         = app_role.key
      id                   = random_uuid.role[app_role.key].result
      value                = app_role.key
      enabled              = true
    }
  }
}

# api://<client-id> is accepted by every tenant's URI policy (no verified domain needed).
resource "azuread_application_identifier_uri" "gateway" {
  application_id = azuread_application.gateway.id
  identifier_uri = "api://${azuread_application.gateway.client_id}"
}

resource "azuread_service_principal" "gateway" {
  client_id                    = azuread_application.gateway.client_id
  app_role_assignment_required = true
  owners                       = var.owner_object_ids
}

resource "azuread_application" "agent" {
  for_each         = var.agents
  display_name     = each.key
  sign_in_audience = "AzureADMyOrg"
  owners           = var.owner_object_ids
  notes            = "MCP Gateway agent. Owner: ${each.value.owner}. ${each.value.purpose}"
}

resource "azuread_service_principal" "agent" {
  for_each  = var.agents
  client_id = azuread_application.agent[each.key].client_id
  owners    = var.owner_object_ids
}

resource "azuread_app_role_assignment" "agent" {
  for_each            = local.assignments
  app_role_id         = random_uuid.role[each.value.role].result
  principal_object_id = azuread_service_principal.agent[each.value.agent].object_id
  resource_object_id  = azuread_service_principal.gateway.object_id

  depends_on = [azuread_application.gateway]
}
