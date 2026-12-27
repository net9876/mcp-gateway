# Entra objects for the gateway (DEC-06): the gateway resource app with app roles, and
# one app registration + service principal per agent, with app-role assignments.
# R2 (ADR 0016): a delegated user scope on the gateway, user access roles, an optional
# public host app users sign in through, user role assignments, and an API on agents that
# act for users.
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
  # name => { description, member types }. Read/Invoke are held by agents and users;
  # user access roles only by users; Mcp.Admin only by agents (IDN-012).
  app_roles = merge(
    {
      "Mcp.Tools.Read"   = { description = "List tools the caller is granted", members = ["Application", "User"] }
      "Mcp.Tools.Invoke" = { description = "List and call tools the caller is granted", members = ["Application", "User"] }
      "Mcp.Admin"        = { description = "Administer the gateway (control plane)", members = ["Application"] }
    },
    { for k, d in var.user_access_roles : k => { description = d, members = ["User"] } },
  )
  assignments = merge([
    for agent, cfg in var.agents : {
      for role in cfg.roles : "${agent}/${role}" => { agent = agent, role = role }
    }
  ]...)
  workload_assignments = merge([
    for agent, cfg in var.workload_agents : {
      for role in cfg.on_behalf_of ? [] : cfg.roles : "${agent}/${role}" => { principal_id = cfg.principal_id, role = role }
    }
  ]...)
  user_assignments = merge([
    for label, u in var.users : {
      for role in u.roles : "${label}/${role}" => { object_id = u.object_id, role = role }
    }
  ]...)
  delegating_agents = { for k, a in var.agents : k => a if a.on_behalf_of }
  # agent name => client ID, for apps registered elsewhere that act for users (ADR 0018)
  external_delegating = { for k, a in var.workload_agents : k => a.client_id if a.on_behalf_of }
  # Applications that may obtain the gateway's user scope without a consent prompt.
  gateway_preauthorized = merge(
    var.host_app_name == null ? {} : { host = azuread_application.host[0].client_id },
    { for k, _ in local.delegating_agents : "agent:${k}" => azuread_application.agent[k].client_id },
    { for k, id in local.external_delegating : "workload:${k}" => id },
  )
}

resource "random_uuid" "user_scope" {}

resource "random_uuid" "agent_scope" {
  for_each = local.delegating_agents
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

    # IDN-005: the delegated scope users (through a host) and agents acting for them hold.
    oauth2_permission_scope {
      id                         = random_uuid.user_scope.result
      value                      = var.user_scope
      type                       = "User"
      enabled                    = true
      admin_consent_display_name = "Use the MCP gateway"
      admin_consent_description  = "Call MCP tools through the gateway as the signed-in user, within the user's and the client's permissions."
      user_consent_display_name  = "Use the MCP gateway"
      user_consent_description   = "Call MCP tools through the gateway as you."
    }
  }

  lifecycle {
    # Managed by azuread_application_identifier_uri below; without this every apply
    # would remove api://<client-id> again (tokens for that audience would then fail).
    ignore_changes = [identifier_uris]
  }

  dynamic "app_role" {
    for_each = local.app_roles
    content {
      allowed_member_types = app_role.value.members
      description          = app_role.value.description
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

  # IDN-007: an agent that acts for users exposes its own API; the user's token for it is
  # what the agent exchanges (on-behalf-of) for a gateway token.
  dynamic "api" {
    for_each = each.value.on_behalf_of ? [1] : []
    content {
      requested_access_token_version = 2
      oauth2_permission_scope {
        id                         = random_uuid.agent_scope[each.key].result
        value                      = "access_as_user"
        type                       = "User"
        enabled                    = true
        admin_consent_display_name = "Let ${each.key} act for the user"
        admin_consent_description  = "Allows ${each.key} to call the MCP gateway for the signed-in user."
        user_consent_display_name  = "Let ${each.key} act for you"
        user_consent_description   = "Allows ${each.key} to call the MCP gateway for you."
      }
    }
  }

  dynamic "required_resource_access" {
    for_each = each.value.on_behalf_of ? [1] : []
    content {
      resource_app_id = azuread_application.gateway.client_id
      resource_access {
        id   = random_uuid.user_scope.result
        type = "Scope"
      }
    }
  }

  lifecycle {
    ignore_changes = [identifier_uris] # azuread_application_identifier_uri.agent
  }
}

resource "azuread_application_identifier_uri" "agent" {
  for_each       = local.delegating_agents
  application_id = azuread_application.agent[each.key].id
  identifier_uri = "api://${azuread_application.agent[each.key].client_id}"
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

resource "azuread_app_role_assignment" "workload_agent" {
  for_each            = local.workload_assignments
  app_role_id         = random_uuid.role[each.value.role].result
  principal_object_id = each.value.principal_id
  resource_object_id  = azuread_service_principal.gateway.object_id

  depends_on = [azuread_application.gateway]
}

# --- Users (R2: IDN-005, IDN-007; ADR 0016) ----------------------------------------------

# Public client (no secret) users sign in through: device code for the example host, and
# a localhost redirect for desktop MCP hosts configured with this client ID (IDN-004:
# pre-registered client; Entra has no DCR or CIMD).
resource "azuread_application" "host" {
  count                          = var.host_app_name == null ? 0 : 1
  display_name                   = var.host_app_name
  sign_in_audience               = "AzureADMyOrg"
  owners                         = var.owner_object_ids
  fallback_public_client_enabled = true
  notes                          = "MCP host users sign in through (public client). Managed by Terraform."

  public_client {
    redirect_uris = ["http://localhost"]
  }

  required_resource_access {
    resource_app_id = azuread_application.gateway.client_id
    resource_access {
      id   = random_uuid.user_scope.result
      type = "Scope"
    }
  }

  dynamic "required_resource_access" {
    for_each = local.delegating_agents
    content {
      resource_app_id = azuread_application.agent[required_resource_access.key].client_id
      resource_access {
        id   = random_uuid.agent_scope[required_resource_access.key].result
        type = "Scope"
      }
    }
  }
}

resource "azuread_service_principal" "host" {
  count     = var.host_app_name == null ? 0 : 1
  client_id = azuread_application.host[0].client_id
  owners    = var.owner_object_ids
}

# Pre-authorization: no consent prompt for the gateway's user scope (host, delegating
# agents) or for a delegating agent's API (host).
resource "azuread_application_pre_authorized" "gateway" {
  for_each             = local.gateway_preauthorized
  application_id       = azuread_application.gateway.id
  authorized_client_id = each.value
  permission_ids       = [random_uuid.user_scope.result]
}

resource "azuread_application_pre_authorized" "agent" {
  for_each             = var.host_app_name == null ? {} : local.delegating_agents
  application_id       = azuread_application.agent[each.key].id
  authorized_client_id = azuread_application.host[0].client_id
  permission_ids       = [random_uuid.agent_scope[each.key].result]
}

# The gateway service principal requires assignment, so only users given a role here can
# get a token for it at all.
resource "azuread_app_role_assignment" "user" {
  for_each            = local.user_assignments
  app_role_id         = random_uuid.role[each.value.role].result
  principal_object_id = each.value.object_id
  resource_object_id  = azuread_service_principal.gateway.object_id

  depends_on = [azuread_application.gateway]
}

# --- An upstream that decides on the user itself (ADR 0018) --------------------------------------
# The gateway exchanges the user's token (on-behalf-of) for one with this API as audience. It
# proves itself with its managed identity, which the gateway app trusts: no client secret.

resource "azuread_application_federated_identity_credential" "gateway" {
  count          = var.payments_api_name == null ? 0 : 1
  application_id = azuread_application.gateway.id
  display_name   = "managed-identity"
  description    = "The gateway's managed identity, for on-behalf-of exchanges"
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://login.microsoftonline.com/${var.tenant_id}/v2.0"
  subject        = var.gateway_identity_principal_id
}

resource "random_uuid" "payments_scope" {
  count = var.payments_api_name == null ? 0 : 1
}

resource "azuread_application" "payments" {
  count            = var.payments_api_name == null ? 0 : 1
  display_name     = var.payments_api_name
  sign_in_audience = "AzureADMyOrg"
  owners           = var.owner_object_ids
  notes            = "MiniBank payments for signed-in users (servers/minibank-payments). Managed by Terraform."

  api {
    requested_access_token_version = 2
    oauth2_permission_scope {
      id                         = random_uuid.payments_scope[0].result
      value                      = "Payments.Read"
      type                       = "Admin"
      enabled                    = true
      admin_consent_display_name = "Read payments shared with the user"
      admin_consent_description  = "Lets the MCP gateway read synthetic payments for the signed-in user."
    }
  }

  lifecycle {
    ignore_changes = [identifier_uris] # azuread_application_identifier_uri.payments
  }
}

resource "azuread_application_identifier_uri" "payments" {
  count          = var.payments_api_name == null ? 0 : 1
  application_id = azuread_application.payments[0].id
  identifier_uri = "api://${azuread_application.payments[0].client_id}"
}

resource "azuread_service_principal" "payments" {
  count     = var.payments_api_name == null ? 0 : 1
  client_id = azuread_application.payments[0].client_id
  owners    = var.owner_object_ids
}

resource "azuread_application_pre_authorized" "payments" {
  count                = var.payments_api_name == null ? 0 : 1
  application_id       = azuread_application.payments[0].id
  authorized_client_id = azuread_application.gateway.client_id
  permission_ids       = [random_uuid.payments_scope[0].result]
}
