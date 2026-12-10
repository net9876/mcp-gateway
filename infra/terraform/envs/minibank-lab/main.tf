# MiniBank lab deployment of the gateway. M1: Entra objects only.
# Compute (Container Apps, PostgreSQL, Key Vault, ACR) is added in M4 in rg-minibank-lab,
# which is owned by the MiniBank stack and will only be read through data sources.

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
  }
  # Values come from a git-ignored backend.local.hcl (same storage pattern as MiniBank,
  # separate key: mcp-gateway/minibank-lab.tfstate). See backend.hcl.example.
  backend "azurerm" {}
}

provider "azuread" {}

data "azuread_client_config" "current" {}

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
  }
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
