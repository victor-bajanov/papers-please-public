# SPDX-License-Identifier: BUSL-1.1
# tofu test for the infra root (mock provider: nothing is created and no
# credentials are needed). Run: tofu -chdir=infra init -backend=false && tofu -chdir=infra test

mock_provider "cloudflare" {
  mock_resource "cloudflare_zero_trust_access_application" {
    defaults = {
      aud = "mock-aud-0123456789abcdef"
    }
  }
}

variables {
  cloudflare_account_id  = "0123456789abcdef0123456789abcdef"
  allowed_emails         = ["operator@example.test"]
  extra_allowed_emails   = { "approvals-dev" = ["tester@example.test"], "approvals" = ["prod-only@example.test"], "gmail" = ["other@example.test"] }
  access_allowed_idp_ids = ["idp-1"]
}

run "the_dev_module_is_wired_with_the_dev_host_and_access_kind" {
  command = apply

  assert {
    condition     = output.approvals_your_tenant_dev_host == "approve-your-tenant-dev.example.com"
    error_message = "the dev module serves the Q8 dev host"
  }
  assert {
    condition     = module.approvals_your_tenant_dev.host == "approve-your-tenant-dev.example.com"
    error_message = "the host output is the module's host"
  }
  assert {
    condition     = output.approvals_your_tenant_dev_aud == "mock-aud-0123456789abcdef"
    error_message = "identity kind access: the aud output is the site application's aud"
  }
}

run "the_dev_module_keeps_its_device_bypass" {
  command = apply

  assert {
    condition     = module.approvals_your_tenant_dev.device_app_id != null
    error_message = "dev keeps the /device/v1/* bypass for pp (device_api defaults to true)"
  }
}

# Production (Worker "approvals", the top level of apps/approvals/wrangler.jsonc):
# tenant your-tenant on its own host and its own Access applications.
run "the_prod_module_is_wired_with_the_prod_host_and_access_kind" {
  command = apply

  assert {
    condition     = output.approvals_your_tenant_prod_host == "approve-your-tenant.example.com"
    error_message = "the prod module serves approve-your-tenant.example.com"
  }
  assert {
    condition     = module.approvals_your_tenant_prod.host == "approve-your-tenant.example.com"
    error_message = "the host output is the module's host"
  }
  assert {
    condition     = output.approvals_your_tenant_prod_aud == "mock-aud-0123456789abcdef"
    error_message = "identity kind access: the prod aud output is its site application's aud"
  }
}

# Production runs the vault (plan §15 U2), so pp calls the prod device API:
# prod gets the same /device/v1/* bypass as dev, on its own host.
#
# A test assertion sees a module only through its outputs (host, access_aud,
# device_app_id) and the root's own locals, not the resources of module.access
# inside it. So each claim below is checked in two runs. The root run pins the
# host and device_app_id outputs (device_app_id is non-null exactly when the
# access sub-module got device_api = true) and, for the site, the value of
# local.approvals_your_tenant_prod_emails. A run of ./modules/approvals/access, fed
# the host from the root run's output and that local's value as a literal (a
# run exposes outputs only), shows what the module creates for these inputs.
# Not pinned here: what the root actually passes to the prod module as its
# allowed_emails input, idp list, admin groups and session duration. No module
# output exposes them, so a change to those arguments in main.tf (say an extra
# email appended to the prod module's allowed_emails) leaves these runs green.
run "prod_has_a_device_bypass_application_for_its_host" {
  command = apply

  assert {
    condition     = module.approvals_your_tenant_prod.device_app_id != null
    error_message = "prod has a /device/v1/* bypass application (device_api is left at its default, true)"
  }
}

run "prod_device_bypass_covers_the_prod_hosts_device_v1_only" {
  command = apply

  module {
    source = "./modules/approvals/access"
  }

  variables {
    account_id      = "0123456789abcdef0123456789abcdef" # the file-level cloudflare_account_id
    name            = "approvals-your-tenant-prod"
    host            = run.prod_has_a_device_bypass_application_for_its_host.approvals_your_tenant_prod_host
    allowed_emails  = ["operator@example.test"]
    allowed_idp_ids = ["idp-1"] # the file-level access_allowed_idp_ids
  }

  assert {
    condition     = [for d in cloudflare_zero_trust_access_application.device[0].destinations : d.uri] == ["approve-your-tenant.example.com/device/v1/*"]
    error_message = "for the prod host the module creates a device application with exactly the destination <prod host>/device/v1/*"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.device[0].application_id == cloudflare_zero_trust_access_application.device[0].id && cloudflare_zero_trust_access_policy.device[0].decision == "bypass"
    error_message = "for these inputs the device policy is a bypass on that device application"
  }
  assert {
    condition     = output.device_app_id != null
    error_message = "for these inputs the device_app_id output is set, as the root run saw for prod"
  }
}

# The device bypass is the only Access change for prod: the site application
# still guards the whole host (the host and aud outputs), and for the prod
# email local's value the module still allows exactly those emails.
run "the_prod_site_application_still_covers_the_whole_host" {
  command = apply

  assert {
    condition     = output.approvals_your_tenant_prod_aud == "mock-aud-0123456789abcdef" && module.approvals_your_tenant_prod.access_aud != null
    error_message = "prod still has its site application (its aud is the prod aud output)"
  }
  assert {
    condition     = output.approvals_your_tenant_prod_host == "approve-your-tenant.example.com"
    error_message = "the prod site application's host is the prod host"
  }
  assert {
    condition     = local.approvals_your_tenant_prod_emails == tolist(["operator@example.test", "prod-only@example.test"])
    error_message = "local.approvals_your_tenant_prod_emails is the baseline plus extra_allowed_emails[\"approvals\"] (the list the next run feeds the module; the prod module's allowed_emails argument is not checked)"
  }
}

run "for_the_prod_email_local_the_site_module_allows_only_those_emails" {
  command = apply

  module {
    source = "./modules/approvals/access"
  }

  variables {
    account_id      = "0123456789abcdef0123456789abcdef" # the file-level cloudflare_account_id
    name            = "approvals-your-tenant-prod"
    host            = run.the_prod_site_application_still_covers_the_whole_host.approvals_your_tenant_prod_host
    allowed_emails  = ["operator@example.test", "prod-only@example.test"] # the local's value, pinned above
    allowed_idp_ids = ["idp-1"]                                           # the file-level access_allowed_idp_ids
  }

  assert {
    condition     = cloudflare_zero_trust_access_application.site.domain == "approve-your-tenant.example.com"
    error_message = "for the prod host the module creates a site application whose domain is the whole host (no path)"
  }
  assert {
    condition     = tolist(cloudflare_zero_trust_access_application.site.allowed_idps) == tolist(["idp-1"]) && cloudflare_zero_trust_access_application.site.auto_redirect_to_identity
    error_message = "for these inputs the site application requires the given identity providers (the root's prod idp list is not pinned here)"
  }
  assert {
    condition     = cloudflare_zero_trust_access_policy.site.decision == "allow" && cloudflare_zero_trust_access_policy.site.include[0].email == tolist(["operator@example.test", "prod-only@example.test"])
    error_message = "for these emails the module creates a site policy that allows exactly them"
  }
  assert {
    condition = toset([for d in cloudflare_zero_trust_access_application.static.destinations : d.uri]) == toset([
      "approve-your-tenant.example.com/sw.js",
      "approve-your-tenant.example.com/manifest.webmanifest",
      "approve-your-tenant.example.com/icons/*",
    ]) && length(cloudflare_zero_trust_access_application.static.destinations) == 3
    error_message = "for the prod host the module creates a static bypass with exactly its three destinations"
  }
}

# Turning prod's device API on leaves dev as it was.
run "devs_resources_are_unchanged_by_the_prod_flag" {
  command = apply

  assert {
    condition = (
      output.approvals_your_tenant_dev_host == "approve-your-tenant-dev.example.com" &&
      output.approvals_your_tenant_dev_aud == "mock-aud-0123456789abcdef" &&
      module.approvals_your_tenant_dev.device_app_id != null
    )
    error_message = "dev keeps its host, its site application and its device bypass"
  }
  assert {
    condition     = module.approvals_your_tenant_dev.host != module.approvals_your_tenant_prod.host
    error_message = "dev and prod do not share a host (the mock provider gives every application the same id, so ids are not compared)"
  }
  assert {
    condition     = local.approvals_your_tenant_dev_emails == tolist(["operator@example.test", "tester@example.test"])
    error_message = "local.approvals_your_tenant_dev_emails is unchanged (the dev module's allowed_emails argument is not checked)"
  }
  assert {
    condition     = local.device_ratelimit_hosts[0] == "approve-your-tenant-dev.example.com"
    error_message = "the dev host is still first in the device rate-limit hosts"
  }
}

run "devs_device_bypass_still_covers_only_the_dev_hosts_device_v1" {
  command = apply

  module {
    source = "./modules/approvals/access"
  }

  variables {
    account_id      = "0123456789abcdef0123456789abcdef" # the file-level cloudflare_account_id
    name            = "approvals-your-tenant-dev-dev"
    host            = run.devs_resources_are_unchanged_by_the_prod_flag.approvals_your_tenant_dev_host
    allowed_emails  = ["operator@example.test", "tester@example.test"]
    allowed_idp_ids = ["idp-1"] # the file-level access_allowed_idp_ids
  }

  assert {
    condition     = [for d in cloudflare_zero_trust_access_application.device[0].destinations : d.uri] == ["approve-your-tenant-dev.example.com/device/v1/*"]
    error_message = "dev's device application still has exactly the destination <dev host>/device/v1/*"
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.site.domain == "approve-your-tenant-dev.example.com" && tolist(cloudflare_zero_trust_access_application.site.allowed_idps) == tolist(["idp-1"])
    error_message = "dev's site application still covers the dev host with the allowed identity providers"
  }
}

run "the_prod_email_local_is_the_baseline_plus_only_the_approvals_extra_emails" {
  command = plan

  assert {
    condition     = local.approvals_your_tenant_prod_emails == tolist(["operator@example.test", "prod-only@example.test"])
    error_message = "local.approvals_your_tenant_prod_emails = baseline + extra_allowed_emails[\"approvals\"], nothing from other keys"
  }
}

run "without_extra_emails_the_prod_email_local_is_the_baseline" {
  command = plan

  variables {
    extra_allowed_emails = {}
  }

  assert {
    condition     = local.approvals_your_tenant_prod_emails == tolist(["operator@example.test"])
    error_message = "no approvals key: just the baseline"
  }
}

run "the_dev_email_local_is_the_baseline_plus_only_its_own_extra_emails" {
  command = plan

  assert {
    condition     = local.approvals_your_tenant_dev_emails == tolist(["operator@example.test", "tester@example.test"])
    error_message = "local.approvals_your_tenant_dev_emails = baseline + extra_allowed_emails[\"approvals-dev\"], nothing from other keys"
  }
}

run "without_extra_emails_the_dev_email_local_is_the_baseline" {
  command = plan

  variables {
    extra_allowed_emails = {}
  }

  assert {
    condition     = local.approvals_your_tenant_dev_emails == tolist(["operator@example.test"])
    error_message = "no approvals-dev key: just the baseline"
  }
}

run "an_empty_operator_email_list_is_refused" {
  command = plan

  variables {
    allowed_emails = []
  }

  expect_failures = [var.allowed_emails]
}

run "an_empty_identity_provider_list_is_refused" {
  command = plan

  variables {
    access_allowed_idp_ids = []
  }

  expect_failures = [var.access_allowed_idp_ids]
}

# D55: one zone rate-limiting rule in front of the device API. The zone has a
# single http_ratelimit entrypoint (and the Free plan one rule), so it lives at
# the root, covers every approvals host on the zone, and uses Free-plan values
# (10 s period and block): 20 requests per 10 s per IP is far above one honest
# pp (one long-poll per 25 s, backing off on errors).
run "the_device_api_has_one_zone_rate_limit_rule" {
  command = plan

  assert {
    condition     = cloudflare_ruleset.device_ratelimit.zone_id == "REPLACE_WITH_YOUR_ZONE_ID"
    error_message = "the rule is on the example.com zone"
  }
  assert {
    condition     = cloudflare_ruleset.device_ratelimit.kind == "zone" && cloudflare_ruleset.device_ratelimit.phase == "http_ratelimit"
    error_message = "a zone entrypoint ruleset in the http_ratelimit phase"
  }
  assert {
    condition     = length(cloudflare_ruleset.device_ratelimit.rules) == 1
    error_message = "exactly one rule (the Free plan allows one)"
  }
  assert {
    condition     = cloudflare_ruleset.device_ratelimit.rules[0].expression == "(starts_with(http.request.uri.path, \"/device/v1/\") and http.host in {\"approve-your-tenant-dev.example.com\" \"approve-your-tenant.example.com\"})"
    error_message = "the device rate-limit rule's expression lists both hosts (dev and prod) on /device/v1/"
  }
  assert {
    condition     = cloudflare_ruleset.device_ratelimit.rules[0].action == "block" && cloudflare_ruleset.device_ratelimit.rules[0].enabled
    error_message = "an enabled block rule"
  }
  assert {
    condition = (
      cloudflare_ruleset.device_ratelimit.rules[0].ratelimit[0].period == 10 &&
      cloudflare_ruleset.device_ratelimit.rules[0].ratelimit[0].requests_per_period == 20 &&
      cloudflare_ruleset.device_ratelimit.rules[0].ratelimit[0].mitigation_timeout == 10 &&
      contains(cloudflare_ruleset.device_ratelimit.rules[0].ratelimit[0].characteristics, "ip.src")
    )
    error_message = "20 requests per 10 s per IP, blocked for 10 s"
  }
}
