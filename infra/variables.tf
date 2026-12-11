# SPDX-License-Identifier: BUSL-1.1
# The same variables codemode-mcp/infra/.env already sets as TF_VAR_* (that
# file is shared; nothing new is added to it for Papers Please).

variable "cloudflare_account_id" {
  description = "Cloudflare account id. TF_VAR_cloudflare_account_id in the op env file."
  type        = string
}

variable "allowed_emails" {
  description = "Operator baseline: emails allowed through every Access application in this root."
  type        = list(string)

  validation {
    condition     = length(var.allowed_emails) > 0
    error_message = "allowed_emails (TF_VAR_allowed_emails) must list at least one operator email."
  }
}

variable "extra_allowed_emails" {
  description = "Per-deployment additional emails keyed by Worker name (\"approvals-dev\" here). TF_VAR_extra_allowed_emails."
  type        = map(list(string))
  default     = {}
}

variable "access_allowed_idp_ids" {
  description = "Identity provider UUIDs allowed to sign in. TF_VAR_access_allowed_idp_ids."
  type        = list(string)

  # An empty list would let every identity provider in the account (one-time
  # PIN included) sign in: a silent widening, so refuse it.
  validation {
    condition     = length(var.access_allowed_idp_ids) > 0
    error_message = "access_allowed_idp_ids (TF_VAR_access_allowed_idp_ids) must list at least one identity provider."
  }
}
