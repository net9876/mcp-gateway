# Entra app for the deploy-lab GitHub Actions workflow (OIDC, no secret). It can only
# build images in the gateway's ACR and roll out the gateway's Container Apps: no rights
# on the resource group, so it cannot touch anything else in it (MiniBank resources).
# Infrastructure changes stay with `terraform apply` run by a person.

terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.7.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
  }
}

variable "app_name" {
  type = string
}

variable "owner_object_ids" {
  type = list(string)
}

variable "github_repository" {
  description = "owner/name"
  type        = string
}

variable "github_subject_prefix" {
  description = <<-EOT
    Start of the OIDC subject GitHub issues for the repository. GitHub uses immutable IDs
    (repo:<owner>@<owner-id>/<name>@<repo-id>), which a renamed or re-created repository
    cannot take over. Read it with:
    gh api repos/<owner>/<name>/actions/oidc/customization/sub --jq .sub_claim_prefix
  EOT
  type        = string
  validation {
    condition     = can(regex("^repo:[^@/]+@[0-9]+/[^@/]+@[0-9]+$", var.github_subject_prefix))
    error_message = "github_subject_prefix must look like repo:<owner>@<id>/<name>@<id>."
  }
}

variable "github_environment" {
  description = "Only jobs running in this GitHub environment (with its approval rule) get a token."
  type        = string
}

variable "acr_id" {
  type = string
}

variable "container_app_ids" {
  type = map(string)
}

variable "container_app_environment_id" {
  type = string
}

resource "azuread_application" "deploy" {
  display_name     = var.app_name
  sign_in_audience = "AzureADMyOrg"
  owners           = var.owner_object_ids
  notes            = "MCP Gateway deploy-lab workflow (GitHub OIDC). Managed by Terraform."
}

resource "azuread_service_principal" "deploy" {
  client_id = azuread_application.deploy.client_id
  owners    = var.owner_object_ids
}

resource "azuread_application_federated_identity_credential" "github" {
  application_id = azuread_application.deploy.id
  display_name   = "github-${var.github_environment}"
  description    = "${var.github_repository}, environment ${var.github_environment}"
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "${var.github_subject_prefix}:environment:${var.github_environment}"
}

# az acr build needs more than AcrPush (scheduleRun); Contributor on this registry only.
resource "azurerm_role_assignment" "acr" {
  scope                = var.acr_id
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.deploy.object_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "apps" {
  for_each             = var.container_app_ids
  scope                = each.value
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.deploy.object_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "environment" {
  scope                = var.container_app_environment_id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.deploy.object_id
  principal_type       = "ServicePrincipal"
}

output "client_id" {
  value = azuread_application.deploy.client_id
}
