# SPDX-License-Identifier: BUSL-1.1
# Read by the upgrade script's paste-check step (tofu output -json).

output "approvals_your_tenant_dev_host" {
  value = module.approvals_your_tenant_dev.host
}

output "approvals_your_tenant_dev_aud" {
  description = "Paste into env.dev TENANTS[\"your-tenant-dev\"].identity.aud in apps/approvals/wrangler.jsonc."
  value       = module.approvals_your_tenant_dev.access_aud
}

output "approvals_your_tenant_prod_host" {
  value = module.approvals_your_tenant_prod.host
}

output "approvals_your_tenant_prod_aud" {
  description = "Paste into the top-level TENANTS[\"your-tenant\"].identity.aud in apps/approvals/wrangler.jsonc."
  value       = module.approvals_your_tenant_prod.access_aud
}
