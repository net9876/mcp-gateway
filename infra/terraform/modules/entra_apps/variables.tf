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
    client_id    = string
    principal_id = string
    roles        = list(string)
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
