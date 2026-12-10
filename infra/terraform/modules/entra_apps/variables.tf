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
  }))
  validation {
    condition = alltrue(flatten([
      for a in values(var.agents) : [for r in a.roles : contains(["Mcp.Tools.Read", "Mcp.Tools.Invoke", "Mcp.Admin"], r)]
    ]))
    error_message = "Agent roles must be Mcp.Tools.Read, Mcp.Tools.Invoke or Mcp.Admin."
  }
}
