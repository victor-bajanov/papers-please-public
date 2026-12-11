# SPDX-License-Identifier: BUSL-1.1
# One tenant in one environment of the approvals Worker (design §8.3).
# The hostname itself is the Worker's custom-domain route (wrangler.jsonc);
# this module adds the identity provisioning in front of it. The provider is
# configured by the root module.

locals {
  name = "approvals-${var.tenant}-${var.environment}"
}

module "access" {
  source = "./access"
  count  = var.identity_kind == "access" ? 1 : 0

  account_id       = var.cloudflare_account_id
  name             = local.name
  host             = var.host
  allowed_emails   = var.allowed_emails
  allowed_idp_ids  = var.access_allowed_idp_ids
  session_duration = var.session_duration
  admin_group_ids  = var.admin_group_ids
  device_api       = var.device_api
}
