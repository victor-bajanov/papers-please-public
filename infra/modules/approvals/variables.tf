# SPDX-License-Identifier: BUSL-1.1

variable "cloudflare_account_id" {
  type = string
}

variable "tenant" {
  description = "Tenant slug, as in the Worker's TENANTS (design §3.4)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,30}$", var.tenant))
    error_message = "tenant must match ^[a-z0-9][a-z0-9-]{0,30}$."
  }
}

variable "environment" {
  description = "Deployment environment, e.g. dev or prod."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,15}$", var.environment))
    error_message = "environment must be a short lower-case slug."
  }
}

variable "host" {
  description = "The tenant's approval hostname, approve-<tenant>.<domain> (flat, design §8.1)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.host))
    error_message = "host must be a lower-case hostname with no scheme or path."
  }
}

variable "identity_kind" {
  description = "TENANTS[tenant].identity.kind. Access resources exist only for \"access\" (design §3.7, §8.3)."
  type        = string
  default     = "access"
}

variable "allowed_emails" {
  description = "Emails allowed through the site application."
  type        = list(string)
  default     = []
}

variable "access_allowed_idp_ids" {
  type    = list(string)
  default = []
}

variable "session_duration" {
  type    = string
  default = "24h"
}

variable "device_api" {
  description = "Bypass the gateway on /device/v1/* for the pp client (phase 4b D1). False for a deployment with no device API in use."
  type        = bool
  default     = true
}

variable "admin_group_ids" {
  description = "Access group ids required for /admin. Empty: no admin application."
  type        = list(string)
  default     = []
}
