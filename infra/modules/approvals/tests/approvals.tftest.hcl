# SPDX-License-Identifier: BUSL-1.1
# tofu test for infra/modules/approvals (plan only, mock provider: nothing is
# created and no credentials are needed). Run: pnpm test:infra

mock_provider "cloudflare" {}

variables {
  cloudflare_account_id  = "0123456789abcdef0123456789abcdef"
  tenant                 = "acme"
  environment            = "dev"
  host                   = "approve-acme.example.test"
  allowed_emails         = ["approver@example.test"]
  access_allowed_idp_ids = ["idp-1"]
}

run "access_kind_creates_the_site_static_and_device_apps_and_their_policies" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.site.domain == "approve-acme.example.test"
    error_message = "the site application covers the whole host"
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.site.name == "approvals-acme-dev"
    error_message = "the site application is named approvals-<tenant>-<environment>"
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.site.type == "self_hosted" && cloudflare_zero_trust_access_application.site.session_duration == "24h"
    error_message = "the site application is self_hosted with the default 24h session"
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.static.name == "approvals-acme-dev-static"
    error_message = "the static application is named …-static"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.site.decision == "allow" && tolist(cloudflare_zero_trust_access_policy.site.include[0].email) == tolist(["approver@example.test"])
    error_message = "the site policy allows exactly the listed emails"
  }
  assert {
    condition     = length(cloudflare_zero_trust_access_application.admin) == 0 && length(cloudflare_zero_trust_access_policy.admin) == 0 && length(cloudflare_zero_trust_access_group.allowed) == 0
    error_message = "three applications, three policies and no access group, without admin groups"
  }
}

run "the_static_app_has_exactly_the_three_destinations" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
  }

  assert {
    condition = toset([for d in cloudflare_zero_trust_access_application.static.destinations : d.uri]) == toset([
      "approve-acme.example.test/sw.js",
      "approve-acme.example.test/manifest.webmanifest",
      "approve-acme.example.test/icons/*",
    ]) && length(cloudflare_zero_trust_access_application.static.destinations) == 3
    error_message = "the static application covers /sw.js, /manifest.webmanifest and /icons/* and nothing else"
  }
}

run "the_static_policy_decision_is_bypass_and_includes_everyone" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
  }

  assert {
    condition     = cloudflare_zero_trust_access_policy.static.decision == "bypass"
    error_message = "the static policy is a bypass"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.static.include[0].everyone == true
    error_message = "the static bypass includes everyone"
  }
}

# `pp` has no browser session: the device API bypasses the gateway and the
# Worker authenticates every device request by its signature (phase 4b D1).
run "the_device_app_bypasses_exactly_device_v1" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.device[0].name == "approvals-acme-dev-device" && cloudflare_zero_trust_access_application.device[0].type == "self_hosted"
    error_message = "the device application is named …-device and is self_hosted"
  }
  assert {
    condition     = [for d in cloudflare_zero_trust_access_application.device[0].destinations : d.uri] == ["approve-acme.example.test/device/v1/*"]
    error_message = "the device application has exactly the destination <host>/device/v1/*"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.device[0].application_id == cloudflare_zero_trust_access_application.device[0].id && cloudflare_zero_trust_access_policy.device[0].decision == "bypass" && cloudflare_zero_trust_access_policy.device[0].include[0].everyone == true
    error_message = "the device policy is a bypass on the device application that includes everyone"
  }
  assert {
    condition = toset([for d in cloudflare_zero_trust_access_application.static.destinations : d.uri]) == toset([
      "approve-acme.example.test/sw.js",
      "approve-acme.example.test/manifest.webmanifest",
      "approve-acme.example.test/icons/*",
    ]) && length(cloudflare_zero_trust_access_application.static.destinations) == 3
    error_message = "the static application still has exactly its three destinations"
  }
}

# device_api (default true) gates the device bypass. The default keeps one
# device application and policy, so an existing deployment's plan is unchanged
# (the moved blocks in access/main.tf carry the old unindexed addresses).
run "by_default_the_device_app_and_policy_exist_once" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_application.device) == 1 && length(cloudflare_zero_trust_access_policy.device) == 1
    error_message = "device_api defaults to true: one device application and one device policy"
  }
}

# A deployment with no pp client (production, no vault) gets no bypass at all:
# /device/v1/* then stays behind the site application like every other path.
run "device_api_false_creates_no_device_app_or_policy" {
  command = apply

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-prod"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = ["idp-1"]
    device_api      = false
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_application.device) == 0 && length(cloudflare_zero_trust_access_policy.device) == 0
    error_message = "device_api = false: no device application and no device policy"
  }
  assert {
    condition     = output.device_app_id == null
    error_message = "device_app_id is null without a device application"
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.site.domain == "approve-acme.example.test" && length(cloudflare_zero_trust_access_application.static.destinations) == 3
    error_message = "the site and static applications are unchanged"
  }
}

run "the_tenant_module_passes_device_api_false_to_the_access_sub_module" {
  command = apply

  variables {
    device_api = false
  }

  assert {
    condition     = length(module.access) == 1 && output.device_app_id == null
    error_message = "device_api = false reaches the access sub-module: no device application"
  }
}

run "the_tenant_module_keeps_the_device_app_by_default" {
  command = apply

  assert {
    condition     = output.device_app_id != null
    error_message = "device_api defaults to true: the device application exists"
  }
}

run "the_root_module_creates_the_access_module_for_kind_access" {
  command = plan

  assert {
    condition     = length(module.access) == 1
    error_message = "identity_kind access instantiates the access sub-module"
  }
  assert {
    condition     = output.host == "approve-acme.example.test"
    error_message = "host is passed through"
  }
}

run "a_non_access_kind_creates_no_access_resources_and_aud_is_null" {
  command = plan

  variables {
    identity_kind = "oidc"
  }

  assert {
    condition     = length(module.access) == 0
    error_message = "no Access resources for another identity kind"
  }
  assert {
    condition     = output.access_aud == null
    error_message = "access_aud is null when the tenant is not on Access"
  }
}

run "the_admin_app_exists_only_with_admin_group_ids" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test", "second@example.test"]
    allowed_idp_ids = ["idp-1"]
    admin_group_ids = ["group-admins", "group-owners"]
  }

  assert {
    condition     = length(cloudflare_zero_trust_access_application.admin) == 1 && cloudflare_zero_trust_access_application.admin[0].name == "approvals-acme-dev-admin"
    error_message = "the admin application exists, named …-admin"
  }
  assert {
    condition = toset([for d in cloudflare_zero_trust_access_application.admin[0].destinations : d.uri]) == toset([
      "approve-acme.example.test/admin",
      "approve-acme.example.test/admin/*",
    ])
    error_message = "the admin application covers /admin and /admin/*"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.admin[0].decision == "allow" && tolist(cloudflare_zero_trust_access_policy.admin[0].include[0].group) == tolist(["group-admins", "group-owners"])
    error_message = "the admin policy includes any of the admin groups (OR)"
  }
  # Access evaluates only the most specific application, so the admin policy
  # must repeat the site's email list: group membership alone is not enough.
  # `require` rules are ANDed and an email rule holds one address, so the list
  # goes through one Access group (one require rule), never `require { email }`.
  assert {
    condition     = length(cloudflare_zero_trust_access_group.allowed) == 1 && toset(cloudflare_zero_trust_access_group.allowed[0].include[0].email) == toset(["approver@example.test", "second@example.test"])
    error_message = "one access group includes every allowed email"
  }
  assert {
    condition     = length(cloudflare_zero_trust_access_policy.admin[0].require) == 1 && length(cloudflare_zero_trust_access_policy.admin[0].require[0].group) == 1 && try(length(cloudflare_zero_trust_access_policy.admin[0].require[0].email), 0) == 0
    error_message = "the admin policy requires exactly one rule: membership of the allowed-emails group"
  }
}

run "an_empty_allowed_emails_is_refused_at_plan" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = []
    allowed_idp_ids = ["idp-1"]
  }

  expect_failures = [var.allowed_emails]
}

# An Access application with no allowed_idps lets every identity provider sign
# in (Q15): the access module refuses an empty list, and null, the second way
# to leave it unset.
run "an_empty_allowed_idp_ids_is_refused_at_plan" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = []
  }

  expect_failures = [var.allowed_idp_ids]
}

run "a_null_allowed_idp_ids_is_refused_at_plan" {
  command = plan

  module {
    source = "./access"
  }

  variables {
    name            = "approvals-acme-dev"
    host            = "approve-acme.example.test"
    account_id      = "0123456789abcdef0123456789abcdef"
    allowed_emails  = ["approver@example.test"]
    allowed_idp_ids = null
  }

  expect_failures = [var.allowed_idp_ids]
}

run "a_non_access_kind_still_plans_with_no_idp_ids" {
  command = plan

  variables {
    identity_kind          = "oidc"
    access_allowed_idp_ids = []
  }

  assert {
    condition     = length(module.access) == 0
    error_message = "a non-Access tenant needs no identity provider ids"
  }
}

run "an_invalid_tenant_slug_is_refused" {
  command = plan

  variables {
    tenant = "Acme:evil"
  }

  expect_failures = [var.tenant]
}
