# Azure runtime of the gateway (implementation brief §7, ADR 0008): identity, ACR, Key
# Vault, PostgreSQL (Entra auth only), Container Apps environment, data plane (gateway +
# OPA sidecar), control plane (admin API, drift monitor) and the server-everything fixture.
# Every resource here is owned by this stack and tagged component=mcp-gateway; anything
# shared (resource group, Log Analytics) is passed in and only referenced.

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
  }
}

locals {
  tags         = merge(var.tags, { component = "mcp-gateway" })
  rg_name      = var.create_resource_group ? azurerm_resource_group.this[0].name : var.resource_group_name
  law_id       = var.log_analytics_workspace_id != null ? var.log_analytics_workspace_id : azurerm_log_analytics_workspace.this[0].id
  acr_server   = azurerm_container_registry.this.login_server
  dataplane    = "ca-mcpgw-dataplane"
  controlplane = "ca-mcpgw-controlplane"
  domain       = azurerm_container_app_environment.this.default_domain
  public_fqdn  = "${local.dataplane}.${local.domain}"

  agent_env = {
    for name, id in var.agent_client_ids :
    "MCPGW_${upper(replace(name, "-", "_"))}_CLIENT_ID" => id
  }
  common_env = merge(local.agent_env, {
    MCPGW_TENANT_ID                = var.tenant_id
    MCPGW_AUDIENCE                 = jsonencode([var.gateway_client_id, "api://${var.gateway_client_id}"])
    MCPGW_RESOURCE_URL             = "https://${local.public_fqdn}/mcp"
    MCPGW_ALLOWED_HOSTS            = jsonencode([local.public_fqdn])
    MCPGW_ALLOWED_ORIGINS          = jsonencode(["https://${local.public_fqdn}"])
    MCPGW_OPA_URL                  = "http://127.0.0.1:8181"
    MCPGW_DATABASE_URL             = "postgresql+asyncpg://${azurerm_user_assigned_identity.gateway.name}@${azurerm_postgresql_flexible_server.this.fqdn}:5432/mcpgw"
    MCPGW_DATABASE_ENTRA_AUTH      = "true"
    MCPGW_STATE_STORE              = "database" # 2025-era client sessions shared by replicas (ADR 0009)
    MCPGW_ADMISSION_STORE          = "database" # rate/quota counters shared by replicas (ADR 0011)
    MCPGW_DATAPLANE_REPLICAS       = tostring(var.dataplane_max_replicas)
    MCPGW_KEY_VAULT_URL            = azurerm_key_vault.this.vault_uri
    MCPGW_AZURE_CLIENT_ID          = azurerm_user_assigned_identity.gateway.client_id
    MCPGW_REGISTRY_REFRESH_SECONDS = "10"
  })
}

resource "azurerm_resource_group" "this" {
  count    = var.create_resource_group ? 1 : 0
  name     = var.resource_group_name
  location = var.location
  tags     = local.tags
}

resource "azurerm_log_analytics_workspace" "this" {
  count               = var.log_analytics_workspace_id == null ? 1 : 0
  name                = "log-mcpgw-${var.name_suffix}"
  location            = var.location
  resource_group_name = local.rg_name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = local.tags
}

# --- Identity ---------------------------------------------------------------------------

resource "azurerm_user_assigned_identity" "gateway" {
  name                = "id-mcpgw-${var.name_suffix}"
  location            = var.location
  resource_group_name = local.rg_name
  tags                = local.tags
}

# --- Container registry -----------------------------------------------------------------

resource "azurerm_container_registry" "this" {
  name                = "acrmcpgw${var.name_suffix}"
  location            = var.location
  resource_group_name = local.rg_name
  sku                 = "Basic"
  admin_enabled       = false
  tags                = local.tags
}

resource "azurerm_role_assignment" "acr_pull" {
  scope                = azurerm_container_registry.this.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.gateway.principal_id
  principal_type       = "ServicePrincipal"
}

# --- Key Vault (upstream credentials) ---------------------------------------------------

resource "azurerm_key_vault" "this" {
  name                          = "kv-mcpgw-${var.name_suffix}"
  location                      = var.location
  resource_group_name           = local.rg_name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = false # lab (DEC-08): destroy must be complete; production: true
  soft_delete_retention_days    = 7
  public_network_access_enabled = true
  tags                          = local.tags
}

resource "azurerm_role_assignment" "kv_gateway" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.gateway.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "kv_deployer" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = var.deployer_object_id
}

# --- PostgreSQL (registry cache, runtime state, admin audit) ----------------------------

resource "azurerm_postgresql_flexible_server" "this" {
  name                          = "psql-mcpgw-${var.name_suffix}"
  location                      = var.location
  resource_group_name           = local.rg_name
  version                       = var.postgres_version
  sku_name                      = var.postgres_sku
  storage_mb                    = var.postgres_storage_mb
  backup_retention_days         = 7
  public_network_access_enabled = true # lab: no VNet (architecture §10.4); Entra-only sign-in

  authentication {
    active_directory_auth_enabled = true
    password_auth_enabled         = false
    tenant_id                     = var.tenant_id
  }

  tags = local.tags

  lifecycle {
    ignore_changes = [zone] # Azure picks the zone
  }
}

resource "azurerm_postgresql_flexible_server_database" "mcpgw" {
  name      = "mcpgw"
  server_id = azurerm_postgresql_flexible_server.this.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

# The gateway runs migrations, so its identity is an Entra admin of this lab server.
resource "azurerm_postgresql_flexible_server_active_directory_administrator" "gateway" {
  server_name         = azurerm_postgresql_flexible_server.this.name
  resource_group_name = local.rg_name
  tenant_id           = var.tenant_id
  object_id           = azurerm_user_assigned_identity.gateway.principal_id
  principal_name      = azurerm_user_assigned_identity.gateway.name
  principal_type      = "ServicePrincipal"
}

resource "azurerm_postgresql_flexible_server_active_directory_administrator" "deployer" {
  server_name         = azurerm_postgresql_flexible_server.this.name
  resource_group_name = local.rg_name
  tenant_id           = var.tenant_id
  object_id           = var.deployer_object_id
  principal_name      = var.deployer_principal_name
  principal_type      = var.deployer_principal_type
}

resource "azurerm_postgresql_flexible_server_firewall_rule" "azure" {
  name             = "allow-azure-services"
  server_id        = azurerm_postgresql_flexible_server.this.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

resource "azurerm_postgresql_flexible_server_firewall_rule" "admin" {
  for_each         = toset(var.admin_ip_ranges)
  name             = "admin-${replace(replace(each.value, ".", "-"), "/", "_")}"
  server_id        = azurerm_postgresql_flexible_server.this.id
  start_ip_address = cidrhost(each.value, 0)
  end_ip_address   = cidrhost(each.value, -1)
}

# --- Container Apps ---------------------------------------------------------------------

resource "azurerm_container_app_environment" "this" {
  name                       = "cae-mcpgw-${var.name_suffix}"
  location                   = var.location
  resource_group_name        = local.rg_name
  log_analytics_workspace_id = local.law_id
  logs_destination           = "log-analytics"
  tags                       = local.tags

  # Azure creates new environments with this built-in profile; declaring it keeps
  # Terraform from trying to remove it. Consumption only: no Dedicated profiles, so no
  # environment management charge (docs/cost-estimate.md).
  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
}

resource "azurerm_container_app" "dataplane" {
  name                         = local.dataplane
  resource_group_name          = local.rg_name
  container_app_environment_id = azurerm_container_app_environment.this.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  tags                         = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.gateway.id]
  }

  registry {
    server   = local.acr_server
    identity = azurerm_user_assigned_identity.gateway.id
  }

  ingress {
    external_enabled = true
    target_port      = 8080
    transport        = "auto"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
    dynamic "ip_security_restriction" {
      for_each = var.allowed_ip_ranges
      content {
        name             = "allow-${ip_security_restriction.key}"
        action           = "Allow"
        ip_address_range = ip_security_restriction.value
      }
    }
  }

  template {
    min_replicas = var.dataplane_min_replicas
    max_replicas = var.dataplane_max_replicas

    container {
      name   = "gateway"
      image  = "${local.acr_server}/mcpgw:${var.image_tag}"
      cpu    = 0.5
      memory = "1Gi"
      dynamic "env" {
        for_each = merge(local.common_env, { MCPGW_ROLE = "dataplane" })
        content {
          name  = env.key
          value = env.value
        }
      }
      liveness_probe {
        transport = "HTTP"
        port      = 8080
        path      = "/healthz"
      }
      readiness_probe {
        transport = "HTTP"
        port      = 8080
        path      = "/healthz"
      }
    }

    # Policy decision point next to the gateway (architecture: OPA sidecar).
    container {
      name   = "opa"
      image  = "${local.acr_server}/mcpgw-opa:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"
      liveness_probe {
        transport = "HTTP"
        port      = 8181
        path      = "/health"
      }
    }
  }

  lifecycle {
    # Rollouts after creation come from the deploy-lab workflow (az containerapp update).
    ignore_changes = [template[0].container[0].image, template[0].container[1].image]
  }

  depends_on = [
    azurerm_role_assignment.acr_pull,
    azurerm_role_assignment.kv_gateway,
    azurerm_postgresql_flexible_server_active_directory_administrator.gateway,
    azurerm_postgresql_flexible_server_database.mcpgw,
  ]
}

resource "azurerm_container_app" "controlplane" {
  name                         = local.controlplane
  resource_group_name          = local.rg_name
  container_app_environment_id = azurerm_container_app_environment.this.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  tags                         = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.gateway.id]
  }

  registry {
    server   = local.acr_server
    identity = azurerm_user_assigned_identity.gateway.id
  }

  ingress {
    external_enabled = false # reachable inside the environment only
    target_port      = 8080
    transport        = "auto"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.controlplane_min_replicas
    max_replicas = 1

    container {
      name   = "gateway"
      image  = "${local.acr_server}/mcpgw:${var.image_tag}"
      cpu    = 0.5
      memory = "1Gi"
      dynamic "env" {
        for_each = merge(local.common_env, { MCPGW_ROLE = "controlplane" })
        content {
          name  = env.key
          value = env.value
        }
      }
      liveness_probe {
        transport = "HTTP"
        port      = 8080
        path      = "/healthz"
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  depends_on = [
    azurerm_role_assignment.acr_pull,
    azurerm_role_assignment.kv_gateway,
    azurerm_postgresql_flexible_server_active_directory_administrator.gateway,
    azurerm_postgresql_flexible_server_database.mcpgw,
  ]
}

# Official MCP test server (registry/servers/everything.yaml: http://everything/mcp). The
# app name is the host name other apps in the environment use.
resource "azurerm_container_app" "everything" {
  name                         = "everything"
  resource_group_name          = local.rg_name
  container_app_environment_id = azurerm_container_app_environment.this.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  tags                         = local.tags

  ingress {
    external_enabled = false
    target_port      = 80
    transport        = "auto"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 0
    max_replicas = 1
    container {
      name    = "everything"
      image   = var.everything_image
      cpu     = 0.5
      memory  = "1Gi"
      command = ["npx", "-y", "@modelcontextprotocol/server-everything@2.4.1", "streamableHttp"]
      env {
        name  = "PORT"
        value = "80"
      }
      # server-everything listens on loopback unless told otherwise; ingress needs all
      # interfaces. The app is internal-only, so this exposes nothing outside the environment.
      env {
        name  = "HOST"
        value = "0.0.0.0"
      }
    }
  }
}

# --- Optional budget (DEC-11) -----------------------------------------------------------

resource "azurerm_consumption_budget_resource_group" "gateway" {
  count             = var.budget_amount == null ? 0 : 1
  name              = "budget-mcpgw-${var.name_suffix}"
  resource_group_id = var.create_resource_group ? azurerm_resource_group.this[0].id : "/subscriptions/${data.azurerm_client_config.current.subscription_id}/resourceGroups/${var.resource_group_name}"
  amount            = var.budget_amount
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  filter {
    tag {
      name   = "component"
      values = ["mcp-gateway"]
    }
  }

  notification {
    enabled        = true
    threshold      = 80
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Forecasted"
    contact_emails = var.budget_contact_emails
  }

  notification {
    enabled        = true
    threshold      = 100
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Actual"
    contact_emails = var.budget_contact_emails
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}

data "azurerm_client_config" "current" {}

# --- stdio host (PROTO-006, SEC-008) --------------------------------------------------------
# server-everything over stdio behind the stdio host (registry/servers/everything-stdio.yaml:
# http://everything-stdio/mcp). Its own identity can only pull images: the stdio server never
# holds the gateway's database, Key Vault or Entra rights.
resource "azurerm_user_assigned_identity" "stdio" {
  name                = "id-mcpgw-stdio-${var.name_suffix}"
  location            = var.location
  resource_group_name = local.rg_name
  tags                = local.tags
}

resource "azurerm_role_assignment" "stdio_acr_pull" {
  scope                = azurerm_container_registry.this.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.stdio.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_container_app" "everything_stdio" {
  name                         = "everything-stdio"
  resource_group_name          = local.rg_name
  container_app_environment_id = azurerm_container_app_environment.this.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  tags                         = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.stdio.id]
  }

  registry {
    server   = local.acr_server
    identity = azurerm_user_assigned_identity.stdio.id
  }

  ingress {
    external_enabled = false
    target_port      = 8080
    transport        = "auto"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 0
    max_replicas = 1

    container {
      name   = "stdio-host"
      image  = "${local.acr_server}/mcpgw-stdio-everything:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"
      env {
        name  = "MCPGW_STDIO_ALLOWED_HOSTS"
        value = jsonencode(["everything-stdio", "everything-stdio:80"])
      }
      liveness_probe {
        transport = "HTTP"
        port      = 8080
        path      = "/healthz"
      }
    }
  }

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  depends_on = [azurerm_role_assignment.stdio_acr_pull]
}
