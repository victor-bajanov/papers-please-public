# SPDX-License-Identifier: BUSL-1.1

output "host" {
  value = var.host
}

output "access_aud" {
  description = "The site application's audience tag, pasted into TENANTS. Null when the tenant is not on Access."
  value       = one(module.access[*].aud)
}

output "device_app_id" {
  description = "The device bypass application's id. Null without Access or with device_api false."
  value       = one(module.access[*].device_app_id)
}
