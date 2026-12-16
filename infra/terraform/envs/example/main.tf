# Example environment for adopters (DEC-05): a fresh subscription, everything created here,
# including the resource group and a Log Analytics workspace. Copy, set the variables, and
# configure a backend (see ../minibank-lab/backend.hcl.example).

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.7.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }
}

provider "azuread" {}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = true
      recover_soft_deleted_key_vaults = false
    }
  }
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "resource_group_name" {
  type    = string
  default = "rg-mcpgw-example"
}

variable "image_tag" {
  type    = string
  default = "bootstrap"
}

variable "github_repository" {
  description = "owner/name of your fork, for the deploy-lab workflow."
  type        = string
}

variable "github_subject_prefix" {
  description = "OIDC subject prefix GitHub issues for the repository (immutable IDs): gh api repos/<owner>/<name>/actions/oidc/customization/sub --jq .sub_claim_prefix. Set in the git-ignored terraform.tfvars."
  type        = string
}

data "azuread_client_config" "current" {}

data "azuread_user" "deployer" {
  object_id = data.azuread_client_config.current.object_id
}

resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

module "entra" {
  source           = "../../modules/entra_apps"
  gateway_app_name = "mcpgw-example"
  owner_object_ids = [data.azuread_client_config.current.object_id]
  agents = {
    "agent-sample-lab"   = { owner = "you", roles = ["Mcp.Tools.Invoke"] }
    "agent-noaccess-lab" = { owner = "you", roles = [] }
  }
}

module "platform" {
  source                  = "../../modules/lab_platform"
  name_suffix             = random_string.suffix.result
  location                = var.location
  resource_group_name     = var.resource_group_name
  create_resource_group   = true
  tenant_id               = data.azuread_client_config.current.tenant_id
  gateway_client_id       = module.entra.gateway_client_id
  agent_client_ids        = module.entra.agent_client_ids
  image_tag               = var.image_tag
  deployer_object_id      = data.azuread_client_config.current.object_id
  deployer_principal_name = data.azuread_user.deployer.user_principal_name
}

module "deploy_oidc" {
  source                       = "../../modules/github_deploy"
  app_name                     = "mcpgw-example-deploy-github"
  owner_object_ids             = [data.azuread_client_config.current.object_id]
  github_repository            = var.github_repository
  github_subject_prefix        = var.github_subject_prefix
  github_environment           = "lab"
  acr_id                       = module.platform.acr_id
  container_app_ids            = module.platform.container_app_ids
  container_app_environment_id = module.platform.container_app_environment_id
}

output "gateway_url" {
  value = module.platform.gateway_url
}
