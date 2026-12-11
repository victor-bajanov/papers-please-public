# SPDX-License-Identifier: BUSL-1.1
# Papers Please infra root (design §8.3). One module instance per tenant and
# environment: your-tenant-dev (approvals-dev) and your-tenant (production, approvals).
#
# Every command against this root runs through infra/tofu.sh, which wraps
#   op run --env-file=<codemode-mcp/infra/.env> --env-file=infra/.env -- tofu -chdir=infra …
# The first file sets the TF_VAR_* values for the variables below (plan Q22);
# the second, last, sets CLOUDFLARE_API_TOKEN to the papers-please-infra token
# (infra/create-infra-token.sh), so tofu never runs with the deploy token. State is local (infra/terraform.tfstate,
# gitignored). The owner's approvals upgrade scripts (dev and prod) are the intended callers.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.40"
    }
  }
}

# Auth from CLOUDFLARE_API_TOKEN: the papers-please-infra token (Access on the
# account, WAF on the zone), not the wrangler deploy token.
provider "cloudflare" {}

locals {
  # The operator baseline plus the grants scoped to this deployment only,
  # keyed by Worker name as in codemode-mcp's extra_allowed_emails.
  approvals_your_tenant_dev_emails  = concat(var.allowed_emails, lookup(var.extra_allowed_emails, "approvals-dev", []))
  approvals_your_tenant_prod_emails = concat(var.allowed_emails, lookup(var.extra_allowed_emails, "approvals", []))
}

# approvals-dev, tenant your-tenant-dev. The host is also env.dev.routes[0] in
# apps/approvals/wrangler.jsonc (a custom domain created by wrangler deploy).
module "approvals_your_tenant_dev" {
  source = "./modules/approvals"

  cloudflare_account_id  = var.cloudflare_account_id
  tenant                 = "your-tenant-dev"
  environment            = "dev"
  host                   = "approve-your-tenant-dev.example.com"
  identity_kind          = "access"
  allowed_emails         = local.approvals_your_tenant_dev_emails
  access_allowed_idp_ids = var.access_allowed_idp_ids
}

# approvals (production), tenant your-tenant. The host is also the top-level
# routes[0] in apps/approvals/wrangler.jsonc. Production runs the vault (plan
# §15 U2), so pp calls /device/v1/* here as in dev: device_api is left at its
# default (true), which adds the device bypass for this host, and the host is
# in device_ratelimit_hosts. The Workers authenticate every device request.
module "approvals_your_tenant_prod" {
  source = "./modules/approvals"

  cloudflare_account_id  = var.cloudflare_account_id
  tenant                 = "your-tenant"
  environment            = "prod"
  host                   = "approve-your-tenant.example.com"
  identity_kind          = "access"
  allowed_emails         = local.approvals_your_tenant_prod_emails
  access_allowed_idp_ids = var.access_allowed_idp_ids
}

# D55: the zone rate-limiting rule in front of the device API. The Workers limit
# device calls by client address, but every refusal before that limiter (a
# wrong path, method, query or oversize body) and every 429 writes a log line
# the Worker cannot bound; a rule at the edge can. The zone has one
# http_ratelimit entrypoint (and the Free plan one rule), so it is defined here
# once for every approvals host on the zone, not per tenant module: add a new
# tenant's host to local.device_ratelimit_hosts when it has a device API
# (dev and production both do). Free-plan values: a 10 s period and block for 10 s;
# 20 requests per 10 s per IP is far above one honest pp (one long-poll per
# 25 s, backing off on errors).
locals {
  example_zone_id = "REPLACE_WITH_YOUR_ZONE_ID" # example.com; not a secret
  device_ratelimit_hosts  = [module.approvals_your_tenant_dev.host, module.approvals_your_tenant_prod.host]
}

resource "cloudflare_ruleset" "device_ratelimit" {
  zone_id     = local.example_zone_id
  name        = "papers-please device API rate limit"
  description = "D55: per-IP limit on /device/v1/ for the approvals hosts"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    description = "pp device API: per-IP limit (D55)"
    expression  = "(starts_with(http.request.uri.path, \"/device/v1/\") and http.host in {${join(" ", [for h in local.device_ratelimit_hosts : "\"${h}\""])}})"
    action      = "block"
    enabled     = true

    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 10
      requests_per_period = 20
      mitigation_timeout  = 10
    }
  }
}
