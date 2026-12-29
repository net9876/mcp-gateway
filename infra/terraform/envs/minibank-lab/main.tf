# MiniBank lab deployment of the gateway: Entra objects (M1) and the Azure runtime (M4) in
# rg-minibank-lab. The resource group, Log Analytics and Application Insights belong to the
# MiniBank stack and are only read through data sources: nothing here changes them.

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
  }
  # Values come from a git-ignored backend.local.hcl (same storage pattern as MiniBank,
  # separate key: mcp-gateway/minibank-lab.tfstate). See backend.hcl.example.
  backend "azurerm" {}
}

provider "azuread" {}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = true # DEC-08: destroy/redeploy reuses the name
      recover_soft_deleted_key_vaults = false
    }
  }
}

variable "image_tag" {
  description = "Image tag in the gateway ACR at creation (scripts/lab-deploy.ps1 builds it first)."
  type        = string
  default     = "bootstrap"
}

variable "allowed_ip_ranges" {
  description = "CIDRs of agent hosts allowed to reach the gateway. Empty = open (Entra still required)."
  type        = list(string)
  default     = []
}

variable "admin_ip_ranges" {
  description = "Operator CIDRs allowed to reach PostgreSQL directly."
  type        = list(string)
  default     = []
}

variable "budget_amount" {
  description = "Monthly budget for the gateway resources; null until decided (DEC-11)."
  type        = number
  default     = null
}

variable "budget_contact_emails" {
  type    = list(string)
  default = []
}

variable "otlp_endpoint" {
  description = "Grafana Cloud OTLP endpoint (ADR 0013); set in the git-ignored terraform.tfvars after the Key Vault secret grafana-otlp-headers exists. null = export off."
  type        = string
  default     = null
}

variable "github_repository" {
  description = "owner/name of the repository whose deploy-lab workflow may deploy (OIDC)."
  type        = string
  default     = "net9876/mcp-gateway"
}

variable "github_subject_prefix" {
  description = "OIDC subject prefix GitHub issues for the repository (immutable IDs): gh api repos/<owner>/<name>/actions/oidc/customization/sub --jq .sub_claim_prefix. Set in the git-ignored terraform.tfvars."
  type        = string
}

variable "workload_agents" {
  description = "Agents with a managed identity of their own, e.g. agent-payment-hold (terraform output payment_hold_identity in a2a-gateway). Set in the git-ignored terraform.tfvars."
  type = map(object({
    client_id    = string
    principal_id = optional(string)
    roles        = optional(list(string), [])
    on_behalf_of = optional(bool, false)
  }))
  default = {}
}

variable "user_identity" {
  description = "Payments for signed-in users (ADR 0018, docs/user-identity-rollout.md). null = off."
  type = object({
    # payment ID => object IDs of the users it is shared with
    payment_readers = map(list(string))
    # label => object ID of a user who may use the payment tool at all
    users = map(string)
    # a2a-gateway: terraform output user_identity, and `a2agw delegation-key public`
    delegation_issuer = string
    delegation_keys   = map(string)
    # a2a-gateway: terraform output multi_hop (ADR 0019, docs/task-grants.md)
    grant_authority = optional(object({ url = string, scope = string }))
  })
  default = null
}

data "azuread_client_config" "current" {}

data "azuread_user" "deployer" {
  object_id = data.azuread_client_config.current.object_id
}

# --- MiniBank-owned, read only -----------------------------------------------------------

data "azurerm_resource_group" "lab" {
  name = "rg-minibank-lab"
}

data "azurerm_log_analytics_workspace" "minibank" {
  name                = "log-minibank-bd8c986a874d"
  resource_group_name = data.azurerm_resource_group.lab.name
}

resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

locals {
  # One role assignment per user and role: the deployer may also be a payment user.
  deployer_pays = var.user_identity == null ? false : contains(values(var.user_identity.users), data.azuread_user.deployer.object_id)
}

module "entra" {
  source           = "../../modules/entra_apps"
  gateway_app_name = "mcpgw-lab"
  owner_object_ids = [data.azuread_client_config.current.object_id]
  agents = {
    "agent-sample-lab" = {
      owner   = "gateway-maintainers"
      purpose = "Sample agent for examples/agent_client.py and M1 acceptance tests."
      roles   = ["Mcp.Tools.Invoke"]
    }
    "agent-noaccess-lab" = {
      owner   = "gateway-maintainers"
      purpose = "Negative tests: no roles, no grants."
      roles   = []
    }
    "agent-delegate-lab" = {
      owner        = "gateway-maintainers"
      purpose      = "Acts for signed-in users (on-behalf-of) in examples/user_client.py."
      roles        = []
      on_behalf_of = true
    }
  }
  workload_agents = var.workload_agents
  # R2 (ADR 0016): users sign in through the host app; the deployer is the lab user.
  host_app_name = "mcpgw-lab-host"
  user_access_roles = {
    "Mcp.Users.Lab"    = "Lab users: servers whose manifests list this role"
    "Mcp.Payments.Lab" = "Payment tools for signed-in users (ADR 0018)"
  }
  payments_api_name             = var.user_identity == null ? null : "mcpgw-minibank-payments"
  tenant_id                     = data.azuread_client_config.current.tenant_id
  gateway_identity_principal_id = module.lab.gateway_identity_principal_id
  users = merge({
    deployer = {
      object_id = data.azuread_user.deployer.object_id
      roles     = concat(["Mcp.Tools.Invoke", "Mcp.Users.Lab"], local.deployer_pays ? ["Mcp.Payments.Lab"] : [])
    }
    }, var.user_identity == null ? {} : {
    for label, id in var.user_identity.users : label => { object_id = id, roles = ["Mcp.Tools.Invoke", "Mcp.Payments.Lab"] }
    if id != data.azuread_user.deployer.object_id
  })
}

output "user_scope" {
  value = module.entra.user_scope
}

output "host_client_id" {
  value = module.entra.host_client_id
}

output "agent_user_scopes" {
  value = module.entra.agent_user_scopes
}

output "gateway_client_id" {
  value = module.entra.gateway_client_id
}

output "gateway_scope" {
  value = module.entra.gateway_scope
}

output "agent_client_ids" {
  value = module.entra.agent_client_ids
}

module "lab" {
  source                     = "../../modules/lab_platform"
  name_suffix                = random_string.suffix.result
  location                   = data.azurerm_resource_group.lab.location
  resource_group_name        = data.azurerm_resource_group.lab.name
  create_resource_group      = false
  log_analytics_workspace_id = data.azurerm_log_analytics_workspace.minibank.id
  tenant_id                  = data.azuread_client_config.current.tenant_id
  gateway_client_id          = module.entra.gateway_client_id
  agent_client_ids           = module.entra.agent_client_ids
  user_client_ids            = compact([module.entra.host_client_id])
  image_tag                  = var.image_tag
  allowed_ip_ranges          = var.allowed_ip_ranges
  admin_ip_ranges            = var.admin_ip_ranges
  deployer_object_id         = data.azuread_client_config.current.object_id
  deployer_principal_name    = data.azuread_user.deployer.user_principal_name
  budget_amount              = var.budget_amount
  budget_contact_emails      = var.budget_contact_emails
  otlp_endpoint              = var.otlp_endpoint
  user_identity = var.user_identity == null ? null : {
    payments_client_id = module.entra.payments_client_id
    payment_readers    = var.user_identity.payment_readers
    delegation_issuer  = var.user_identity.delegation_issuer
    delegation_keys    = var.user_identity.delegation_keys
    grant_authority    = var.user_identity.grant_authority
  }
}

module "deploy_oidc" {
  source                       = "../../modules/github_deploy"
  app_name                     = "mcpgw-deploy-github"
  owner_object_ids             = [data.azuread_client_config.current.object_id]
  github_repository            = var.github_repository
  github_subject_prefix        = var.github_subject_prefix
  github_environment           = "lab"
  acr_id                       = module.lab.acr_id
  container_app_ids            = module.lab.container_app_ids
  container_app_environment_id = module.lab.container_app_environment_id
}

output "gateway_identity_name" {
  description = "For a2a-gateway's terraform.tfvars (mcp_gateway_identity, ADR 0019)."
  value       = module.lab.gateway_identity_name
}

output "gateway_url" {
  value = module.lab.gateway_url
}

output "lab" {
  description = "Names the lab scripts and the deploy-lab workflow use."
  value = {
    resource_group   = module.lab.resource_group_name
    acr_name         = module.lab.acr_name
    acr_login_server = module.lab.acr_login_server
    key_vault_name   = module.lab.key_vault_name
    postgres_server  = module.lab.postgres_server_name
    postgres_fqdn    = module.lab.postgres_fqdn
    dataplane_app    = module.lab.dataplane_app
    controlplane_app = module.lab.controlplane_app
    gateway_identity = module.lab.gateway_identity_name
    audit_export_job = module.lab.audit_export_job
    audit_export_url = module.lab.audit_export_url
  }
}

output "deploy_client_id" {
  description = "AZURE_CLIENT_ID for the deploy-lab workflow (GitHub environment 'lab')."
  value       = module.deploy_oidc.client_id
}
