variable "gateway_app_name" {
  description = "Display name of the gateway resource app, e.g. mcpgw-lab."
  type        = string
}

variable "owner_object_ids" {
  description = "Object IDs of the users/SPs that own the app registrations (at least the deployer)."
  type        = list(string)
}

variable "agents" {
  description = "Agents keyed by app display name. roles: subset of Mcp.Tools.Read, Mcp.Tools.Invoke, Mcp.Admin."
  type = map(object({
    owner   = string
    purpose = optional(string, "")
    roles   = list(string)
    # IDN-007: the agent may act for signed-in users. It gets an API of its own
    # (api://<client-id>/access_as_user) for the host to call, and is pre-authorized for
    # the gateway's user scope, which it obtains with the on-behalf-of flow.
    on_behalf_of = optional(bool, false)
  }))
  validation {
    condition = alltrue(flatten([
      for a in values(var.agents) : [for r in a.roles : contains(["Mcp.Tools.Read", "Mcp.Tools.Invoke", "Mcp.Admin"], r)]
    ]))
    error_message = "Agent roles must be Mcp.Tools.Read, Mcp.Tools.Invoke or Mcp.Admin."
  }
}

variable "workload_agents" {
  description = "Agents that sign in with an existing managed identity (no app registration, no secret), keyed by agent name. Only the app roles are assigned here."
  type = map(object({
    client_id = string
    # Required for roles; not used for an agent that acts for users.
    principal_id = optional(string)
    roles        = optional(list(string), [])
    # ADR 0018: an app registered elsewhere that calls only for signed-in users. It is
    # pre-authorized for the gateway's user scope and gets no app role: no user, no access.
    on_behalf_of = optional(bool, false)
  }))
  default = {}
  validation {
    condition = alltrue(flatten([
      for a in values(var.workload_agents) : [for r in a.roles : contains(["Mcp.Tools.Read", "Mcp.Tools.Invoke"], r)]
    ]))
    error_message = "Workload agent roles must be Mcp.Tools.Read or Mcp.Tools.Invoke."
  }
}

# --- Users (R2: IDN-005, IDN-007; ADR 0016) ----------------------------------------------

variable "user_scope" {
  description = "Delegated scope on the gateway app that user tokens carry (MCPGW_USER_SCOPE)."
  type        = string
  default     = "Mcp.Access"
}

variable "user_access_roles" {
  description = "App roles that open servers to users (value => description). Servers list them in user_roles."
  type        = map(string)
  default     = {}
}

variable "host_app_name" {
  description = "Display name of the public client app users sign in through (device code or a localhost redirect). null = no host app."
  type        = string
  default     = null
}

variable "users" {
  description = "Users keyed by a stable label: object ID and gateway app roles (Mcp.Tools.Read/Invoke plus user access roles)."
  type = map(object({
    object_id = string
    roles     = list(string)
  }))
  default = {}
}

# --- An upstream that decides on the user itself (ADR 0018) --------------------------------------

variable "payments_api_name" {
  description = "Display name of the payment server's API app. null = none, and no federated credential on the gateway app."
  type        = string
  default     = null
}

variable "tenant_id" {
  description = "Issuer of the managed identity's tokens. Needed with payments_api_name."
  type        = string
  default     = null
}

variable "gateway_identity_principal_id" {
  description = "Object ID of the gateway's managed identity. Needed with payments_api_name."
  type        = string
  default     = null
}
