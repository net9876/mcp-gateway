variable "name_suffix" {
  description = "Lowercase alphanumeric suffix for globally unique names (ACR, Key Vault, PostgreSQL)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{4,10}$", var.name_suffix))
    error_message = "name_suffix must be 4-10 lowercase letters or digits."
  }
}

variable "location" {
  type = string
}

variable "resource_group_name" {
  type = string
}

variable "create_resource_group" {
  description = "true for a fresh subscription; false when the group exists and belongs to another stack (MiniBank)."
  type        = bool
  default     = false
}

variable "log_analytics_workspace_id" {
  description = "Existing workspace for Container Apps logs. null = create one with the gateway."
  type        = string
  default     = null
}

variable "tenant_id" {
  type = string
}

variable "gateway_client_id" {
  description = "Client ID of the gateway's Entra resource app (token audience)."
  type        = string
}

variable "agent_client_ids" {
  description = "Agent name => Entra client ID; becomes MCPGW_<NAME>_CLIENT_ID for client_id_env in registry/agents."
  type        = map(string)
  default     = {}
}

variable "user_client_ids" {
  description = "Pre-registered host apps users sign in through (MCPGW_USER_CLIENT_IDS, ADR 0016)."
  type        = list(string)
  default     = []
}

variable "image_tag" {
  description = "Tag of the images in the gateway ACR (mcpgw, mcpgw-opa and the fixtures), used when the apps are created. Later rollouts (deploy-lab workflow) change images outside Terraform."
  type        = string
}

variable "allowed_ip_ranges" {
  description = "CIDRs allowed to reach the data plane (known agent hosts). Empty = no IP restriction."
  type        = list(string)
  default     = []
}

variable "admin_ip_ranges" {
  description = "CIDRs allowed to reach PostgreSQL directly (operators running mcpgw db / suspend). Azure services are always allowed."
  type        = list(string)
  default     = []
}

variable "deployer_object_id" {
  description = "Object ID of the person deploying: Key Vault Secrets Officer and PostgreSQL Entra admin."
  type        = string
}

variable "deployer_principal_name" {
  description = "UPN (users) or display name (service principals) of the deployer, for the PostgreSQL Entra admin."
  type        = string
}

variable "deployer_principal_type" {
  type    = string
  default = "User"
  validation {
    condition     = contains(["User", "ServicePrincipal", "Group"], var.deployer_principal_type)
    error_message = "deployer_principal_type must be User, ServicePrincipal or Group."
  }
}

variable "postgres_version" {
  type    = string
  default = "18"
}

variable "postgres_sku" {
  type    = string
  default = "B_Standard_B1ms"
}

variable "postgres_storage_mb" {
  type    = number
  default = 32768
}

variable "dataplane_min_replicas" {
  description = "0 = scale to zero when idle (lab). Kill-switch propagation then starts at the first request."
  type        = number
  default     = 0
}

variable "dataplane_max_replicas" {
  type    = number
  default = 3
}

variable "controlplane_min_replicas" {
  description = "1 keeps the drift monitor running; 0 saves cost (drifted tools are still hidden at list time)."
  type        = number
  default     = 0
}

variable "budget_amount" {
  description = "Monthly budget in the billing currency for resources tagged component=mcp-gateway. null = no budget (DEC-11: set after reviewing docs/cost-estimate.md)."
  type        = number
  default     = null
}

variable "budget_contact_emails" {
  type    = list(string)
  default = []
}

variable "budget_start_date" {
  description = "First day of a month, RFC 3339. Only used when budget_amount is set."
  type        = string
  default     = "2026-12-01T00:00:00Z"
}

variable "audit_retention_days" {
  description = "Time-based retention of the audit export container (WORM). Unlocked in the lab."
  type        = number
  default     = 30
  validation {
    condition     = var.audit_retention_days >= 1 && var.audit_retention_days <= 146000
    error_message = "audit_retention_days must be 1-146000."
  }
}

variable "audit_export_cron" {
  description = "When the audit export job runs (UTC). It exports everything recorded before 00:00 UTC."
  type        = string
  default     = "30 0 * * *"
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "otlp_endpoint" {
  description = "OTLP/HTTP base URL for traces and metrics (ADR 0013), e.g. the Grafana Cloud stack's https://otlp-gateway-<zone>.grafana.net/otlp. null = export off."
  type        = string
  default     = null
  validation {
    condition     = var.otlp_endpoint == null || can(regex("^https://", var.otlp_endpoint))
    error_message = "otlp_endpoint must be an https:// URL."
  }
}

variable "otlp_headers_secret_name" {
  description = "Key Vault secret holding the OTEL_EXPORTER_OTLP_HEADERS value (the owner creates it before setting otlp_endpoint)."
  type        = string
  default     = "grafana-otlp-headers"
}

variable "user_identity" {
  description = "The user's identity at upstreams (ADR 0018): the payment server's audience, who reads which payment (user object IDs), and the A2A gateway whose signed limits are trusted. null = off."
  type = object({
    payments_client_id = string
    payment_readers    = map(list(string))
    delegation_issuer  = string
    delegation_keys    = map(string)
    # ADR 0019: where that gateway answers whether a task grant is still valid. null = agents
    # that require a grant are refused.
    grant_authority = optional(object({ url = string, scope = string }))
  })
  default = null
}
