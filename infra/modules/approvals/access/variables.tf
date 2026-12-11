# SPDX-License-Identifier: BUSL-1.1

variable "account_id" {
  type = string
}

variable "name" {
  description = "Application name prefix: approvals-<tenant>-<environment>."
  type        = string
}

variable "host" {
  type = string
}

variable "allowed_emails" {
  description = "Emails allowed through the site (and, with admin_group_ids, required on /admin). At least one."
  type        = list(string)

  # An allow policy with an empty include is an apply-time API error; fail at plan.
  validation {
    condition     = length(var.allowed_emails) > 0
    error_message = "allowed_emails must list at least one email for an Access tenant."
  }
}

variable "allowed_idp_ids" {
  description = "Identity providers allowed to sign in to the site. At least one."
  type        = list(string)

  # With no allowed_idps the Access application lets every identity provider
  # sign in. try() makes null (the second way to leave it unset) a validation
  # failure too, not an evaluation error.
  validation {
    condition     = try(length(var.allowed_idp_ids) > 0, false)
    error_message = "allowed_idp_ids must list at least one identity provider for an Access tenant: an empty list would let every identity provider sign in."
  }
}

variable "session_duration" {
  type    = string
  default = "24h"
}

variable "device_api" {
  description = "Create the /device/v1/* bypass application and policy for the pp client."
  type        = bool
  default     = true
}

variable "admin_group_ids" {
  type    = list(string)
  default = []
}
