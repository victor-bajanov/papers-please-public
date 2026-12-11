# SPDX-License-Identifier: BUSL-1.1

output "aud" {
  description = "The site application's audience tag (TENANTS[tenant].identity.aud)."
  value       = cloudflare_zero_trust_access_application.site.aud
}

output "device_app_id" {
  description = "The device bypass application's id; null when device_api is false."
  value       = var.device_api ? cloudflare_zero_trust_access_application.device[0].id : null
}
